//! The gateway's HTTP listener. Each request has one deadline for its
//! headers and one for its body, both on the gateway's clock.
use crate::{ConnectionId, GatewayResult};
use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use commonware_runtime::Clock as _;
use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::watch;
use tower::ServiceExt as _;

/// How long a client may take over each stage of a request. The daemon's
/// `--header-timeout` and `--body-timeout` flags override these defaults.
#[derive(Clone, Copy, Debug)]
pub struct RequestTimeouts {
    /// From accept, or from the end of the connection's previous response,
    /// until the next request's headers have arrived.
    pub headers: Duration,
    /// From a request's headers until its whole body has arrived.
    pub body: Duration,
}

impl Default for RequestTimeouts {
    fn default() -> Self {
        Self {
            // Far beyond what a client that is sending needs, and short
            // enough to free idle and stalled sockets within half a minute.
            headers: Duration::from_secs(30),
            // Carries the largest upload, a 32 MiB audio file, at about
            // 2.2 Mbit/s.
            body: Duration::from_secs(120),
        }
    }
}

/// A request body that had not arrived by its deadline.
#[derive(Debug, thiserror::Error)]
#[error("request body did not arrive in time")]
pub(crate) struct BodyTimedOut;

/// The refusal for a request body that could not be read: its deadline
/// passed, or it was too large or broken.
pub(crate) fn unread_body(error: &axum::Error) -> StatusCode {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = cause {
        if error.is::<BodyTimedOut>() {
            return StatusCode::REQUEST_TIMEOUT;
        }
        cause = error.source();
    }
    StatusCode::PAYLOAD_TOO_LARGE
}

/// After an accept failure other than a peer's reset, such as running out
/// of file descriptors, the listener pauses before accepting again.
const ACCEPT_RETRY: Duration = Duration::from_secs(1);

/// Listener tasks belong to the daemon; accepted jobs belong to its job table.
/// Both request deadlines are timed on `context`.
pub async fn serve_listener(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    shutdown: watch::Receiver<bool>,
    context: Arc<commonware_runtime::tokio::Context>,
    timeouts: RequestTimeouts,
) -> GatewayResult<()> {
    let mut connections = tokio::task::JoinSet::new();
    let mut stopping = shutdown.clone();
    let stop = async move {
        let _ = stopping.wait_for(|stop| *stop).await;
    };
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(connection(
                        stream,
                        app.clone(),
                        context.clone(),
                        timeouts,
                        shutdown.clone(),
                    ));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                    ) => {}
                Err(error) => {
                    error!("gateway accept failed: {error}");
                    context.sleep(ACCEPT_RETRY).await;
                }
            },
        }
        while connections.try_join_next().is_some() {}
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
    Ok(())
}

/// Serves one connection. When a request's headers have not arrived by their
/// deadline the connection is shut down gracefully: hyper closes an HTTP/1
/// connection at once when no request has been fully read (including one
/// whose headers are still arriving), and HTTP/2 gets a GOAWAY, so a request
/// already sent is answered rather than lost. A connection still open one
/// more header deadline after that is dropped. A body's deadline fails only
/// its request.
async fn connection(
    stream: tokio::net::TcpStream,
    app: axum::Router,
    context: Arc<commonware_runtime::tokio::Context>,
    timeouts: RequestTimeouts,
    mut shutdown: watch::Receiver<bool>,
) {
    let id = ConnectionId::next();
    // Requests whose responses have not finished.
    let (active, mut activity) = watch::channel(0_usize);
    let active = Arc::new(active);
    let service = {
        let context = context.clone();
        hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
            let started = Started::new(active.clone());
            let expiry = context.sleep(timeouts.body);
            let mut request = request.map(|body| {
                Body::new(Bounded {
                    body: Body::new(body),
                    expiry: Box::pin(expiry),
                })
            });
            request
                .extensions_mut()
                .insert(axum::extract::ConnectInfo(id.clone()));
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(request)
                    .await
                    .unwrap_or_else(|never| match never {});
                Ok::<_, Infallible>(response.map(|body| {
                    Body::new(Answering {
                        body,
                        _started: started,
                    })
                }))
            }
        })
    };
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    builder.http2().enable_connect_protocol();
    let connection =
        builder.serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(stream), service);
    tokio::pin!(connection);
    // Armed while the connection waits for a request's headers.
    let mut deadline = Some(context.current() + timeouts.headers);
    let mut closing = false;
    loop {
        let expiry = async {
            match deadline {
                Some(deadline) => context.sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            _ = connection.as_mut() => break,
            () = expiry => {
                // Dropping the connection closes its socket.
                if closing {
                    break;
                }
                closing = true;
                connection.as_mut().graceful_shutdown();
                deadline = Some(context.current() + timeouts.headers);
            }
            _ = shutdown.wait_for(|stop| *stop), if !closing => {
                closing = true;
                connection.as_mut().graceful_shutdown();
            }
            Ok(()) = activity.changed() => {
                deadline = (*activity.borrow_and_update() == 0)
                    .then(|| context.current() + timeouts.headers);
            }
        }
    }
}

/// A request in progress; dropped with its response.
struct Started(Arc<watch::Sender<usize>>);

impl Started {
    fn new(active: Arc<watch::Sender<usize>>) -> Self {
        active.send_modify(|active| *active += 1);
        Self(active)
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        self.0.send_modify(|active| *active -= 1);
    }
}

/// A request body that fails once its deadline passes.
struct Bounded {
    body: Body,
    expiry: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl http_body::Body for Bounded {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        let this = self.get_mut();
        if this.expiry.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(axum::Error::new(BodyTimedOut))));
        }
        Pin::new(&mut this.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// A response body that holds its request in progress until it is dropped.
struct Answering {
    body: Body,
    _started: Started,
}

impl http_body::Body for Answering {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests;

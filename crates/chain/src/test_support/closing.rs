//! A server carrier caught between its acceptor ending and its last stream.

use hellas_wire::metadata::Metadata;
use hellas_wire::mux::{MuxStream, MuxTransport, MuxTransportError};
use hellas_wire::transport::{Inbound, StreamTransport, TransportContext};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

/// Stops accepting once [`Closing::close`] is called, as a server does when
/// it tears a connection down. It first opens a stream of its own and keeps
/// it, standing for a handler still finishing, so the carrier outlives the
/// acceptor until [`Closing::release`]. Clients that open a stream in that
/// window meet the transport's refusal.
#[derive(Clone)]
pub struct Closing {
    close: watch::Sender<bool>,
    held: Arc<Mutex<Held>>,
}

/// Streams keeping closing carriers up, until released; after that, a
/// closing carrier keeps nothing and ends at once.
#[derive(Default)]
struct Held {
    released: bool,
    streams: Vec<MuxStream>,
}

impl Default for Closing {
    fn default() -> Self {
        Self {
            close: watch::channel(false).0,
            held: Arc::default(),
        }
    }
}

impl Closing {
    /// Serve `transport` through this switch.
    pub fn wrap(&self, transport: MuxTransport) -> ClosingTransport {
        ClosingTransport {
            inner: transport,
            close: self.close.subscribe(),
            held: self.held.clone(),
        }
    }

    /// Every wrapped transport, and every one wrapped later, stops accepting.
    pub fn close(&self) {
        self.close.send_replace(true);
    }

    /// Drop the held streams, letting the closing carriers end, and hold
    /// none from now on.
    pub fn release(&self) {
        let mut held = self.held.lock().unwrap();
        held.released = true;
        held.streams.clear();
    }
}

pub struct ClosingTransport {
    inner: MuxTransport,
    close: watch::Receiver<bool>,
    held: Arc<Mutex<Held>>,
}

impl StreamTransport for ClosingTransport {
    type Stream = MuxStream;
    type Error = MuxTransportError;

    fn context(&self) -> TransportContext {
        self.inner.context()
    }

    async fn open(&self, method_id: u32, headers: Metadata) -> Result<MuxStream, Self::Error> {
        self.inner.open(method_id, headers).await
    }

    async fn accept(&self) -> Result<Option<Inbound<MuxStream>>, Self::Error> {
        let mut close = self.close.clone();
        tokio::select! {
            biased;
            () = async {
                let _ = close.wait_for(|closed| *closed).await;
            } => {
                let stream = self.inner.open(0, Metadata::new()).await?;
                let mut held = self.held.lock().unwrap();
                if !held.released {
                    held.streams.push(stream);
                }
                Ok(None)
            }
            inbound = self.inner.accept() => inbound,
        }
    }
}

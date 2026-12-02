use super::*;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const SHORT: Duration = Duration::from_millis(50);

async fn serve(
    app: axum::Router,
    jobs: Arc<Jobs>,
    timeouts: RequestTimeouts,
) -> (tokio::net::TcpStream, watch::Sender<bool>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(serve_listener(listener, app, stopped, jobs, timeouts));
    (tokio::net::TcpStream::connect(address).await.unwrap(), stop)
}

#[tokio::test]
async fn a_client_stalled_before_its_headers_end_is_disconnected() {
    let (mut client, _stop) = serve(
        axum::Router::new(),
        crate::test_support::jobs(),
        RequestTimeouts {
            headers: SHORT,
            ..Default::default()
        },
    )
    .await;
    client
        .write_all(b"POST /v1/responses HTTP/1.1\r\nHost: gateway\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.unwrap();
    assert!(answer.is_empty());
}

#[tokio::test]
async fn a_client_stalled_inside_its_body_is_refused_with_408() {
    let fixture = crate::access::tests::Fixture::new().await;
    let archive = tempfile::tempdir().unwrap();
    let jobs = crate::test_support::jobs();
    let app = crate::listener_router(
        axum::Router::new().fallback(|| async { "read" }),
        fixture.access.node(),
        crate::ArchiveOptions {
            directory: archive.path().into(),
            zdr: true,
        },
        jobs.clone(),
        true,
    )
    .await
    .unwrap();
    let (mut client, _stop) = serve(
        app,
        jobs,
        RequestTimeouts {
            body: SHORT,
            ..Default::default()
        },
    )
    .await;
    client
        .write_all(
            format!(
                "POST /v1/responses HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer {}\r\n\
                 Content-Length: 10\r\n\r\nabc",
                fixture.access.bearer()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut status = [0; 12];
    client.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"HTTP/1.1 408");
}

mod hub_responses;

use super::*;
use std::{io::Read, sync::Arc};
use std::{
    io::{BufRead, Write},
    net::TcpListener,
    sync::mpsc,
};

fn pin(name: &str) -> PinTarget {
    PinTarget {
        name: PinName::new(name.into()).unwrap(),
        policy: PinPolicy::Public,
    }
}
fn hub_file(repo: crate::hf::Repo, path: Option<&str>) -> Locator {
    Locator::Hub(crate::hf::ModelReference {
        repo,
        selector: path.map(Into::into),
    })
}
fn path(name: &str) -> Path {
    Path::new(PinName::new(name.into()).unwrap(), String::new()).unwrap()
}
pub(crate) fn https(body: &'static [u8]) -> (url::Url, ureq::Agent, std::thread::JoinHandle<()>) {
    https_with(body, || {})
}
pub(crate) fn https_with(
    body: &'static [u8],
    on_request: impl FnOnce() + Send + 'static,
) -> (url::Url, ureq::Agent, std::thread::JoinHandle<()>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = certified.cert.der().clone();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let http = ureq::Agent::config_builder()
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::new_with_certs(&[
                    ureq::tls::Certificate::from_der(cert.as_ref()).to_owned(),
                ]))
                .build(),
        )
        .build()
        .new_agent();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "https://localhost:{}/file",
        listener.local_addr().unwrap().port()
    )
    .parse()
    .unwrap();
    let serving = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut tls = rustls::StreamOwned::new(
            rustls::ServerConnection::new(Arc::new(tls)).unwrap(),
            socket,
        );
        {
            let mut input = std::io::BufReader::new(&mut tls);
            let mut line = String::new();
            loop {
                line.clear();
                input.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
        }
        on_request();
        write!(
            tls,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        tls.write_all(body).unwrap();
        tls.flush().unwrap();
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    (url, http, serving)
}

#[tokio::test]
async fn cancellation_keeps_the_worker_charge_until_the_blocking_reader_stops() {
    // The reader blocks inside the actual streaming copy; dropping its JoinHandle
    // cannot give its still-owned reservation back to another operation.
    struct Reader {
        entered: Option<mpsc::Sender<()>>,
        release: mpsc::Receiver<()>,
        sent: bool,
    }
    impl Read for Reader {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Ok(0);
            }
            assert_eq!(
                output.len(),
                1,
                "tiny acquisition reads into its reserved allocation"
            );
            self.entered.take().unwrap().send(()).unwrap();
            self.release.recv().unwrap();
            output[0] = b'x';
            self.sent = true;
            Ok(1)
        }
    }
    let pool = Reservations::ram(1);
    let charge = pool.reserve(1).unwrap();
    let (entered, waiting) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let core = Core::new(pool.clone());
    let worker = tokio::task::spawn_blocking(move || {
        let mut buffer = Buffer::new(&core, 1, charge).unwrap();
        buffer
            .fill(
                Reader {
                    entered: Some(entered),
                    release: blocked,
                    sent: false,
                },
                None,
                &core.pool,
            )
            .unwrap();
        finish(buffer, None)
    });
    waiting.recv().unwrap();
    drop(worker);
    assert_eq!(pool.held(), 1);
    assert!(pool.reserve(1).is_err());
    release.send(()).unwrap();
    // Dropping the JoinHandle leaves no owner for the worker's result. Its
    // reservation releases when the staged result is dropped after the read.
    while pool.held() != 0 {
        tokio::task::yield_now().await;
    }
    assert!(pool.reserve(1).is_ok());
}

pub(crate) use crate::content::testing::{framed, hub};
fn repo(kind: crate::hf::RepoKind) -> crate::hf::Repo {
    crate::hf::Repo {
        kind,
        id: "org/repo".into(),
        revision: "a".repeat(40),
        default_branch: false,
    }
}

#[test]
fn hf_git_paths_are_encoded_and_dataset_files_use_the_dataset_endpoint() {
    let pool = Reservations::ram(10_000);
    let (base, serving) = hub(|_| {
        vec![(
            format!(
                "/datasets/org/repo/resolve/{}/a%3Fb%23c%25d%20e.txt",
                "a".repeat(40)
            ),
            200,
            b"git file".to_vec(),
        )]
    });
    let cas = crate::hf::HfCas::new(repo(crate::hf::RepoKind::Dataset)).with_hub(base);
    let file = crate::hf::RepoFile {
        path: "a?b#c%d e.txt".into(),
        size: 8,
        xet_hash: None,
        lfs: None,
    };
    let stage = hf_file(
        &cas,
        &file,
        &Core::new(pool.clone()),
        &BTreeMap::new(),
        None,
    )
    .unwrap();
    serving.join().unwrap();
    assert_eq!(stage.object, ContentRef::for_bytes(b"git file"));
    assert_eq!(pool.held(), 8);
    drop(stage);
    assert_eq!(pool.held(), 0);
}

#[test]
fn new_hf_reconstruction_streams_multiterm_and_nonzero_offset() {
    let mut first = vec![b'x'; hellas_xet::MIN_CHUNK_SIZE];
    first[..12].copy_from_slice(b"prefixhello ");
    let expected = [&first[6..], b"world"].concat();
    let id = hellas_xet::XetHash::hash(&expected);
    let b = framed(&first);
    let c = framed(b"world");
    let one = b;
    let two = c;
    let xorb = hellas_xet::XetHash::ZERO;
    let (base, serving) = hub(|base| {
        let plan=serde_json::json!({"offset_into_first_range":6,"terms":[{"hash":xorb.to_string(),"range":{"start":1,"end":2},"unpacked_length":first.len()},{"hash":xorb.to_string(),"range":{"start":2,"end":3},"unpacked_length":5}],"xorbs":{xorb.to_string():[{"url":format!("{base}/one"),"ranges":[{"chunks":{"start":1,"end":2},"bytes":{"start":0,"end":one.len()-1}}]},{"url":format!("{base}/two"),"ranges":[{"chunks":{"start":2,"end":3},"bytes":{"start":0,"end":two.len()-1}}]}]}}).to_string().into_bytes();
        vec![
            (
                format!("/api/models/org/repo/xet-read-token/{}", "a".repeat(40)),
                200,
                format!("{{\"accessToken\":\"t\",\"casUrl\":\"{base}\"}}").into_bytes(),
            ),
            (format!("/v2/reconstructions/{id}"), 200, plan),
            ("/one".into(), 206, one),
            ("/two".into(), 206, two),
        ]
    });
    let cas = crate::hf::HfCas::new(repo(crate::hf::RepoKind::Model)).with_hub(base);
    let pool = Reservations::ram(16 << 20);
    let mut bytes = Vec::new();
    cas.write_xet(id, expected.len() as u64, &mut bytes, &pool)
        .unwrap();
    serving.join().unwrap();
    assert_eq!(bytes, expected);
    assert_eq!(pool.held(), 0);
}

#[test]
fn legacy_hf_chunking_is_refused_before_writing_with_a_specific_store_error() {
    let short = vec![b'x'; hellas_xet::MIN_CHUNK_SIZE - 64];
    let last = vec![b'y'; hellas_xet::MIN_CHUNK_SIZE];
    let body = [framed(&short), framed(&last)].concat();
    let content = [short, last].concat();
    let id = hellas_xet::XetHash::hash(&content);
    let xorb = hellas_xet::XetHash::ZERO;
    let (base, serving) = hub(|base| {
        vec![
            (format!("/api/models/org/repo/xet-read-token/{}", "a".repeat(40)), 200,
                format!("{{\"accessToken\":\"t\",\"casUrl\":\"{base}\"}}").into_bytes()),
            (format!("/v2/reconstructions/{id}"), 200, serde_json::json!({
                "terms":[{"hash":xorb.to_string(),"range":{"start":0,"end":2},"unpacked_length":content.len()}],
                "xorbs":{xorb.to_string():[{"url":format!("{base}/xorb"),"ranges":[{"chunks":{"start":0,"end":2},"bytes":{"start":0,"end":body.len()-1}}]}]}
            }).to_string().into_bytes()),
            ("/xorb".into(), 206, body),
        ]
    });
    let cas = crate::hf::HfCas::new(repo(crate::hf::RepoKind::Model)).with_hub(base);
    let pool = Reservations::ram(16 << 20);
    let mut bytes = Vec::new();
    let error = cas
        .write_xet(id, content.len() as u64, &mut bytes, &pool)
        .unwrap_err();
    serving.join().unwrap();
    assert!(
        matches!(hf_error(error), Error::Invalid(reason) if reason == crate::hf::LEGACY_CHUNKING)
    );
    assert!(
        matches!(super::super::wire::error(hellas_wire::WireStatus::new(
        hellas_wire::WireCode::InvalidArgument, crate::hf::LEGACY_CHUNKING
    )), Error::Invalid(reason) if reason == crate::hf::LEGACY_CHUNKING)
    );
    assert!(bytes.is_empty());
    assert_eq!(pool.held(), 0);
}

#[tokio::test]
async fn disk_cold_https_streams_an_object_larger_than_any_tree_without_ram_materialization() {
    let data: &'static [u8] = Box::leak(vec![9; MAX_TREE_BYTES + 1].into_boxed_slice());
    let (url, http, serving) = https(data);
    let root = tempfile::tempdir().unwrap();
    let ram = Reservations::ram(2 << 20);
    let mut store = DiskStore::open(
        hellas_private::StoreLocation::for_test(root.path()),
        vec![],
        IndexMode::Resume,
        Some(data.len() as u64),
        ram.clone(),
        false,
    )
    .await
    .unwrap();
    store.core.http = http;
    store.finish_recovery().await.unwrap();
    let acquired = store
        .acquire(
            &Scope::Owner,
            Locator::Https(url),
            None,
            pin("large").into(),
        )
        .await
        .unwrap();
    serving.join().unwrap();
    assert_eq!(acquired.object, ContentRef::for_bytes(data));
    assert_eq!(store.stats().unwrap().used, data.len() as u64);
    assert_eq!(store.stats().unwrap().outstanding, 0);
    assert_eq!(ram.held(), 0);
    let mut read = store
        .read(&Scope::Public, &path("large"), 120_000..140_000)
        .await
        .unwrap();
    let mut actual = Vec::new();
    while let Some(chunk) = read.bytes.next().await {
        actual.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(actual, data[120_000..140_000]);
}

#[tokio::test]
async fn lfs_without_xet_id_requires_matching_sha_and_canonical_content() {
    let revision = "a".repeat(40);
    let object = ContentRef::for_bytes(b"weights");
    let oid = "9a129038d9a00aed0cf6a7ea059ca50a813449061ab87848cf1a13eafdf33b2c".to_owned();
    for (advertised, expected, accepted) in [
        (oid.clone(), object, true),
        ("0".repeat(64), object, false),
        (oid, ContentRef::for_bytes(b"another"), false),
    ] {
        let listing = serde_json::json!([{"type":"file", "path":"weights.bin", "size":7,
            "lfs":{"oid":advertised,"size":7}}]);
        let (base, serving) = hub(|_| {
            vec![
                (
                    format!("/api/models/org/repo/tree/{revision}?recursive=true"),
                    200,
                    listing.to_string().into_bytes(),
                ),
                (
                    format!("/org/repo/resolve/{revision}/weights.bin"),
                    200,
                    b"weights".to_vec(),
                ),
            ]
        });
        let mut store = MemoryStore::new(Reservations::ram(16 << 20));
        store.core.hf_hub = Some(base);
        let result = store
            .acquire(
                &Scope::Owner,
                hub_file(repo(crate::hf::RepoKind::Model), Some("weights.bin")),
                Some(expected),
                pin("weights").into(),
            )
            .await;
        serving.join().unwrap();
        assert_eq!(result.is_ok(), accepted);
        let proofs = LocalStore::Memory(store)
            .verified_hub_files(object)
            .await
            .unwrap();
        assert_eq!(!proofs.is_empty(), accepted);
    }
}

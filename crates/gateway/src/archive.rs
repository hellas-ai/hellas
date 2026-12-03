use axum::{
    body::{Bytes, HttpBody},
    http::HeaderMap,
};
use hellas_auth::authority::UnixMillis;
use serde_json::json;
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};
use tokio::io::AsyncWriteExt;
#[cfg(test)]
mod tests;

#[derive(Clone)]
pub struct ArchiveOptions {
    pub directory: PathBuf,
    pub zdr: bool,
}

#[derive(Clone)]
pub(crate) struct Policy {
    pub options: ArchiveOptions,
    /// The gateway's job table, whose clock stamps and times each exchange.
    jobs: Arc<crate::jobs::Jobs>,
    #[cfg(feature = "otel")]
    failures: opentelemetry::metrics::Counter<u64>,
}

impl Policy {
    pub(crate) fn new(options: ArchiveOptions, jobs: Arc<crate::jobs::Jobs>) -> Self {
        Self {
            options,
            jobs,
            #[cfg(feature = "otel")]
            failures: opentelemetry::global::meter("hellas.gateway.archive")
                .u64_counter("hellas.gateway.archive.failures")
                .build(),
        }
    }

    #[cfg(test)]
    pub(crate) fn prepare(&self) {
        if !self.options.zdr
            && let Err(error) = prepare(&self.options.directory)
        {
            self.failed("prepare", &error);
        }
    }

    fn failed(&self, stage: &'static str, error: &io::Error) {
        // Filesystem error strings can contain paths. Report only bounded
        // classifications, never request bodies, credentials or raw errors.
        warn!(
            target: "hellas_archive",
            archive_stage = stage,
            error_kind = ?error.kind(),
            error_os_code = error.raw_os_error(),
            "archive failed; continuing response delivery"
        );
        #[cfg(feature = "otel")]
        self.failures.add(
            1,
            &[
                opentelemetry::KeyValue::new("archive.stage", stage),
                opentelemetry::KeyValue::new("error.type", format!("{:?}", error.kind())),
            ],
        );
    }
}

pub(crate) fn zdr(headers: &HeaderMap, required: bool) -> Result<bool, &'static str> {
    let values: Vec<_> = headers.get_all("x-hellas-zdr").iter().collect();
    match values.as_slice() {
        [] => Ok(required),
        [value] if *value == "true" => Ok(true),
        [value] if *value == "false" && !required => Ok(false),
        _ => Err("invalid x-hellas-zdr header"),
    }
}

pub(crate) async fn record(
    axum::extract::State(policy): axum::extract::State<Policy>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::{body::Body, http::StatusCode, response::IntoResponse};
    let ephemeral = match zdr(request.headers(), policy.options.zdr) {
        Ok(value) => value,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };
    let (parts, body) = request.into_parts();
    let body =
        match axum::body::to_bytes(body, super::router::request_limit(parts.uri.path())).await {
            Ok(body) => body,
            Err(error) => return crate::listener::unread_body(&error).into_response(),
        };
    if ephemeral {
        // Decide retention on the decoded body: a compressed store=true must
        // not slip past this check onto a retaining upstream.
        // Multipart audio is not JSON and its route has a larger WAV bound.
        // Identity bytes need no decompression; compressed bodies retain the
        // shared decompression limit and still pass through the normal parser.
        let multipart_audio =
            parts.uri.path() == super::audio::PATH && super::audio::is_multipart(&parts.headers);
        let encodings = parts.headers.get_all(axum::http::header::CONTENT_ENCODING);
        let mut encodings = encodings.iter();
        let identity = match (encodings.next(), encodings.next()) {
            (None, None) => true,
            (Some(value), None) => value
                .to_str()
                .ok()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("identity")),
            _ => false,
        };
        let decoded = if multipart_audio && identity {
            std::borrow::Cow::Borrowed(body.as_ref())
        } else {
            match super::affinity::decoded_body(&parts.headers, &body) {
                Ok(decoded) => decoded,
                Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
            }
        };
        if serde_json::from_slice::<serde_json::Value>(&decoded)
            .ok()
            .and_then(|value| value.get("store").cloned())
            == Some(json!(true))
        {
            return (StatusCode::BAD_REQUEST, "ZDR forbids store=true").into_response();
        }
        return next
            .run(axum::extract::Request::from_parts(parts, Body::from(body)))
            .await;
    }
    let archive = match Exchange::new(
        &policy.options.directory,
        parts.uri.path(),
        parts.method.as_str(),
        &body,
        &parts.headers,
        policy.jobs.now(),
    )
    .await
    {
        Ok(archive) => Some(archive),
        Err(error) => {
            policy.failed("request", &error);
            None
        }
    };
    let response = next
        .run(axum::extract::Request::from_parts(parts, Body::from(body)))
        .await;
    match archive {
        Some(archive) => archive_response(policy, archive, response).await,
        None => response,
    }
}

async fn archive_response(
    policy: Policy,
    mut archive: Exchange,
    mut response: axum::response::Response,
) -> axum::response::Response {
    use axum::body::Body;
    if let Some(id) = archive.directory.file_name().and_then(|id| id.to_str()) {
        response
            .headers_mut()
            .insert("x-hellas-request-id", id.parse().unwrap());
    }
    if let Some(backend) = response
        .extensions()
        .get::<super::http_fetch::BackendName>()
    {
        archive.metadata["backend"] = json!(backend.0);
    }
    if let Err(error) = archive
        .head(response.status().as_u16(), response.headers())
        .await
    {
        policy.failed("response_head", &error);
        return response;
    }
    let (parts, body) = response.into_parts();
    if body.is_end_stream() {
        if let Err(error) = archive.finish(policy.jobs.now()).await {
            policy.failed("finish", &error);
        }
        return axum::response::Response::from_parts(parts, body);
    }
    // Forward every frame, so a body's trailers reach the client; only
    // data is archived.
    let mut source = body;
    let mut archive = Some(archive);
    let stream: futures::stream::BoxStream<'static, Result<http_body::Frame<Bytes>, io::Error>> =
        Box::pin(async_stream::try_stream! {
            use http_body_util::BodyExt as _;
            while let Some(frame) = source.frame().await {
                let frame = frame.map_err(|_| io::Error::other("response stream failed"))?;
                if let Some(bytes) = frame.data_ref()
                    && let Some(exchange) = archive.as_mut()
                    && let Err(error) = exchange.chunk(bytes).await
                {
                    policy.failed("response_body", &error);
                    archive = None;
                }
                yield frame;
            }
            if let Some(mut exchange) = archive
                && let Err(error) = exchange.finish(policy.jobs.now()).await
            {
                policy.failed("finish", &error);
            }
        });
    axum::response::Response::from_parts(parts, Body::new(http_body_util::StreamBody::new(stream)))
}

pub(super) fn prepare(path: &Path) -> io::Result<()> {
    hellas_private::create_dir_all_durable(path)?;
    hellas_private::restrict_directory(path)
}

pub(super) struct Exchange {
    directory: PathBuf,
    metadata: serde_json::Value,
    response: tokio::fs::File,
    started: SystemTime,
    bytes: usize,
    response_limit: usize,
}

impl Exchange {
    async fn new(
        root: &Path,
        path: &str,
        method: &str,
        body: &Bytes,
        headers: &HeaderMap,
        started: SystemTime,
    ) -> io::Result<Self> {
        let response_limit = MAX_EXCHANGE_BYTES
            .checked_sub(body.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::FileTooLarge))?;
        let root = root.to_owned();
        let body = body.clone();
        let mut metadata = json!({
            "version": 1, "path": path, "method": method, "complete": false,
            "started_unix_ms": UnixMillis::from(started).0,
            "request_bytes": body.len(),
            "request_content_type": headers.get("content-type").and_then(|value| value.to_str().ok()),
            "request_content_encoding": headers.get("content-encoding").and_then(|value| value.to_str().ok()),
        });
        #[cfg(feature = "otel")]
        {
            let mut context = hellas_wire::metadata::Metadata::new();
            hellas_rpc::telemetry::inject(&tracing::Span::current(), &mut context);
            metadata["traceparent"] =
                json!(context.get("traceparent").and_then(|value| value.as_text()));
        }
        let initial = metadata.clone();
        let (directory, response) = tokio::task::spawn_blocking(move || {
            prepare(&root)?;
            make_room(&root, MAX_EXCHANGES, MAX_ARCHIVE_BYTES)?;
            let directory = root.join(format!("{:032x}", rand::random::<u128>()));
            prepare(&directory)?;
            hellas_private::write_atomically(&directory.join("request.bin"), ".tmp", &body)?;
            write_metadata(&directory, &initial)?;
            let temporary = hellas_private::private_tempfile(&directory, ".response-", ".tmp")?;
            let file = temporary
                .persist(directory.join("response.bin"))
                .map_err(|error| error.error)?;
            Ok::<_, io::Error>((directory, file))
        })
        .await
        .map_err(io::Error::other)??;
        metadata["response_bytes"] = json!(0);
        Ok(Self {
            directory,
            metadata,
            response: tokio::fs::File::from_std(response),
            started,
            bytes: 0,
            response_limit,
        })
    }

    pub(super) async fn head(&mut self, status: u16, headers: &HeaderMap) -> io::Result<()> {
        self.metadata["status"] = json!(status);
        // Protocol metadata only. Arbitrary response headers may carry secrets.
        self.metadata["content_type"] = json!(
            headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
        );
        self.metadata["content_encoding"] = json!(
            headers
                .get("content-encoding")
                .and_then(|value| value.to_str().ok())
        );
        self.save().await
    }

    pub(super) async fn chunk(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > self.response_limit - self.bytes {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.response.write_all(bytes).await?;
        self.bytes += bytes.len();
        Ok(())
    }

    pub(super) async fn finish(&mut self, now: SystemTime) -> io::Result<()> {
        self.response.sync_all().await?;
        self.metadata["response_bytes"] = json!(self.bytes);
        // A wall clock stepped backwards reads as no time at all.
        let duration = now.duration_since(self.started).unwrap_or_default();
        self.metadata["duration_ms"] = json!(duration.as_millis() as u64);
        self.metadata["complete"] = json!(true);
        self.save().await
    }

    async fn save(&self) -> io::Result<()> {
        let directory = self.directory.clone();
        let metadata = self.metadata.clone();
        tokio::task::spawn_blocking(move || write_metadata(&directory, &metadata))
            .await
            .map_err(io::Error::other)?
    }
}

fn write_metadata(directory: &Path, metadata: &serde_json::Value) -> io::Result<()> {
    hellas_private::write_atomically(
        &directory.join("metadata.json"),
        ".tmp",
        &serde_json::to_vec(metadata)?,
    )
}

/// The archive keeps at most this many exchanges and bytes, oldest removed
/// first. Exchanges still being written count at their size so far, so disk
/// use can pass the byte limit by the in-flight exchanges, each capped at
/// [`MAX_EXCHANGE_BYTES`].
const MAX_EXCHANGES: usize = 1024;
const MAX_ARCHIVE_BYTES: u64 = 4 << 30;
/// Request and response bytes captured per exchange. A longer response is
/// still delivered; its archive stays incomplete.
const MAX_EXCHANGE_BYTES: usize = 64 << 20;

/// Removes the least recently written exchanges until one more fits.
fn make_room(root: &Path, max_exchanges: usize, max_bytes: u64) -> io::Result<()> {
    let mut exchanges = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        match exchange_size(&entry) {
            Ok((written, bytes)) => exchanges.push((written, bytes, entry.path())),
            // Another request removed it.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    exchanges.sort_unstable();
    let mut count = exchanges.len();
    let mut bytes: u64 = exchanges.iter().map(|(_, bytes, _)| bytes).sum();
    for (_, size, path) in exchanges {
        if count < max_exchanges && bytes + MAX_EXCHANGE_BYTES as u64 <= max_bytes {
            break;
        }
        match std::fs::remove_dir_all(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        count -= 1;
        bytes -= size;
    }
    Ok(())
}

fn exchange_size(entry: &std::fs::DirEntry) -> io::Result<(std::time::SystemTime, u64)> {
    let mut bytes = 0;
    for file in std::fs::read_dir(entry.path())? {
        bytes += file?.metadata()?.len();
    }
    Ok((entry.metadata()?.modified()?, bytes))
}

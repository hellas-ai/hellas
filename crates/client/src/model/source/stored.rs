//! Read a content-addressed model through the selected provider's content service.
use anyhow::{Context, Result, ensure};
use futures::StreamExt;
use hellas_rpc::{ContentId, ContentRef, protocol::invocation::compute::Model};
use hellas_store::content::{ContentStore, Path, RemoteStore, Reservations, Scope};
use std::{
    ops::Range,
    sync::{Arc, LazyLock},
};

#[derive(Debug, thiserror::Error)]
#[error("model is unavailable under the provider's content policy")]
pub struct ModelUnavailable;

#[derive(Clone)]
pub(crate) struct StoredModel {
    pub(crate) model: Arc<Model>,
    store: Arc<dyn ContentStore>,
    _endpoint: Option<iroh::Endpoint>,
}

// The synchronous GGUF and safetensors parsers also serve callers outside Tokio.
// Drive content requests on one I/O worker, independent of the caller's runtime.
fn peer_io<T: Send + 'static>(
    future: impl Future<Output = Result<T>> + Send + 'static,
) -> Result<T> {
    static IO: LazyLock<std::io::Result<tokio::runtime::Runtime>> = LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("model-content")
            .enable_all()
            .build()
    });
    let runtime = IO
        .as_ref()
        .map_err(|e| anyhow::anyhow!("model content runtime: {e}"))?;
    let (sender, result) = std::sync::mpsc::sync_channel(1);
    runtime.spawn(async move {
        let _ = sender.send(future.await);
    });
    result.recv()?
}

impl StoredModel {
    pub(super) fn open(id: ContentId, seeds: Vec<iroh::EndpointAddr>) -> Result<Self> {
        peer_io(Self::public(id, seeds))
    }

    async fn public(id: ContentId, seeds: Vec<iroh::EndpointAddr>) -> Result<Self> {
        use hellas_rpc::services::content::Content;
        ensure!(!seeds.is_empty(), "no peer known to hold {id}; add ?seed=");
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
            .bind()
            .await?;
        hellas_wire::iroh::close_on_error(&endpoint, async {
            let pool = hellas_wire::iroh::Pool::for_service::<Content>(
                endpoint.clone(),
                Default::default(),
            );
            for seed in seeds {
                let Ok(transport) = pool.transport(seed).await else {
                    continue;
                };
                let remote = RemoteStore::new(
                    transport,
                    Reservations::ram(hellas_channel::content::DEFAULT_MAX_STAGING_BYTES),
                )
                .reuse_read_manifest();
                match Self::connect(id, remote, Some(endpoint.clone())).await {
                    Err(error) if error.is::<ModelUnavailable>() => continue,
                    result => return result,
                }
            }
            Err(ModelUnavailable.into())
        })
        .await
    }

    pub(super) async fn connect(
        id: ContentId,
        remote: impl ContentStore + 'static,
        endpoint: Option<iroh::Endpoint>,
    ) -> Result<Self> {
        let at = Path::object(id);
        let object = match remote.stat(&Scope::Public, &at).await {
            Ok(Some(stat)) => stat.target.object(),
            Ok(None)
            | Err(hellas_store::content::Error::Denied | hellas_store::content::Error::Missing) => {
                return Err(ModelUnavailable.into());
            }
            Err(error) => return Err(error.into()),
        };
        ensure!(
            object.id() == id
                && object.bytes()
                    <= hellas_rpc::protocol::invocation::compute::MAX_ENVIRONMENT_BYTES as u64,
            "unexpected model object identity or size"
        );
        let bytes = read(&remote, &at, object, 0..object.bytes()).await?;
        let model = Model::from_canonical_bytes(&bytes)?;
        ensure!(model.content_id()? == id, "model identity mismatch");

        Ok(Self {
            model: Arc::new(model),
            store: Arc::new(remote),
            _endpoint: endpoint,
        })
    }

    pub(crate) fn object(&self, name: &str) -> Result<ContentRef> {
        self.model
            .assets
            .iter()
            .find(|asset| asset.name == name)
            .map(|asset| asset.object)
            .with_context(|| format!("missing model asset {name}"))
    }

    pub(crate) fn read(&self, object: ContentRef, range: Range<u64>) -> Result<Vec<u8>> {
        let at = Path::object(object.id());
        let store = self.store.clone();
        peer_io(async move { read(&*store, &at, object, range).await })
    }
}

async fn read(
    store: &dyn ContentStore,
    at: &Path,
    expected: ContentRef,
    range: Range<u64>,
) -> Result<Vec<u8>> {
    ensure!(
        range.start <= range.end && range.end <= expected.bytes(),
        "invalid model asset range"
    );
    let mut stream = store.read(&Scope::Public, at, range.clone()).await?;
    ensure!(
        stream.object == expected,
        "peer asset differs from the model"
    );
    let length = usize::try_from(range.end - range.start)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length)?;
    while let Some(chunk) = stream.bytes.next().await {
        let chunk = chunk?;
        ensure!(chunk.len() <= length - bytes.len(), "oversized model range");
        bytes.extend_from_slice(&chunk);
    }
    ensure!(bytes.len() == length, "incomplete model range");
    Ok(bytes)
}

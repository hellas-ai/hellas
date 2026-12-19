//! Model selection and resolution from immutable Hub references or local checkpoints.
mod stored;
use super::lfm3_audio::{MAIN, PROJECTOR, Pair};
use super::{ModelFiles, ModelKind, ModelSpec, gguf, native, qwen3};
use anyhow::{Context, Result, ensure};
use hellas_rpc::ContentRef;
use hellas_store::{
    content::{DiskStore, Locator, ObjectSource, Reservations},
    hf::PinnedFile,
};
use native::{Kind, Origin};
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};
pub use stored::ModelUnavailable;
pub(crate) use stored::StoredModel;

pub(super) struct GgufPath {
    pub source: PathBuf,
    header: Option<tempfile::TempPath>,
}

impl GgufPath {
    pub(super) fn metadata(&self) -> &Path {
        self.header.as_deref().unwrap_or(&self.source)
    }
}

pub(super) struct Gguf {
    pub path: Arc<GgufPath>,
    pub header: Arc<gguf::Header>,
    pub weights: ContentRef,
}

pub(super) enum File {
    Local(PathBuf),
    /// Read in verified ranges from wherever the content store finds it.
    Stored {
        path: PathBuf,
        object: ContentRef,
        source: ObjectSource,
    },
}

impl File {
    pub(super) fn hub(file: PinnedFile) -> Self {
        Self::Stored {
            path: file.path.clone().into(),
            object: file.object,
            source: ObjectSource::Hub(Arc::new(file)),
        }
    }
    pub(super) fn read_range(
        &self,
        range: std::ops::Range<u64>,
        out: &mut impl Write,
    ) -> Result<()> {
        let Self::Stored { object, source, .. } = self else {
            anyhow::bail!("not a stored file");
        };
        let (object, source) = (*object, source.clone());
        let pool = Reservations::ram(hellas_channel::content::DEFAULT_MAX_STAGING_BYTES);
        let bytes =
            stored::content_io(async move { Ok(source.read_range(object, range, &pool).await?) })?;
        Ok(out.write_all(&bytes)?)
    }
    fn path(&self) -> &Path {
        match self {
            Self::Local(path) | Self::Stored { path, .. } => path,
        }
    }

    pub(super) fn register(&self, files: &mut ModelFiles) {
        match self {
            Self::Local(path) => files.local.push(path.clone()),
            Self::Stored {
                source: ObjectSource::Hub(file),
                ..
            } => files.hub.push(file.as_ref().clone()),
            Self::Stored { .. } => {}
        }
    }

    pub(super) fn object(
        &self,
        inspected: &std::collections::BTreeMap<PathBuf, ContentRef>,
    ) -> Result<ContentRef> {
        Ok(match self {
            Self::Local(path) => match inspected.get(path) {
                Some(object) => *object,
                None => hellas_store::content::file_content(path)?,
            },
            Self::Stored { object, .. } => *object,
        })
    }

    fn gguf(&self, store: Option<&DiskStore>) -> Result<Gguf> {
        let (path, header, weights) = match self {
            Self::Local(path) => {
                let inspected = match store {
                    Some(store) => tokio::runtime::Handle::current()
                        .block_on(store.inspect_files(vec![path.clone()]))?,
                    None => Default::default(),
                };
                let header = gguf::read_header(&mut hellas_private::open_regular_file(path)?)?;
                (None, header, self.object(&inspected)?)
            }
            Self::Stored { object, .. } => {
                let weights = *object;
                let (header, bytes) = gguf::remote_header(weights.bytes(), |range, bytes| {
                    self.read_range(range, bytes).map_err(std::io::Error::other)
                })?;
                let mut output = tempfile::Builder::new().suffix(".gguf").tempfile()?;
                output.write_all(&bytes)?;
                (Some(output.into_temp_path()), header, weights)
            }
        };
        Ok(Gguf {
            path: Arc::new(GgufPath {
                source: self.path().into(),
                header: path,
            }),
            header: Arc::new(header),
            weights,
        })
    }
}

pub(super) enum Resolved {
    Gguf(Gguf),
    Lfm3Audio(Arc<Pair>),
    Native(native::Kind, Arc<native::Native>),
}

pub(super) enum Source<'a> {
    Gguf(File),
    Lfm3Audio([PathBuf; 2]),
    Checkpoint(Kind, Origin, Option<&'a ModelSpec>),
}
impl<'a> Source<'a> {
    pub fn open(spec: &'a ModelSpec) -> Result<Self> {
        let path = &spec.model;
        spec.check_locator()?;
        let (origin, selector) = match super::model_locator(path)? {
            Some(Locator::Hellas { id, seeds }) => {
                return Self::peer(StoredModel::open(id, seeds)?);
            }
            Some(Locator::Hub(reference)) => {
                let (repo, selector) = native::hub(reference)?;
                (Origin::Hub(repo), selector)
            }
            Some(Locator::Https(_)) => {
                anyhow::bail!("--model takes a local path, an hf:// locator or hellas://ID")
            }
            None => {
                let metadata = std::fs::metadata(path)?;
                let directory = if metadata.is_dir() {
                    let pair = [path.join(MAIN), path.join(PROJECTOR)];
                    if pair.iter().any(|f| f.is_file()) {
                        ensure!(
                            pair.iter().all(|f| f.is_file()),
                            "LFM3-Audio requires both {MAIN} and {PROJECTOR}"
                        );
                        ensure!(!spec.has_companions(), "LFM3-Audio has a fixed projector");
                        return Ok(Self::Lfm3Audio(pair));
                    }
                    path.as_path()
                } else {
                    ensure!(
                        metadata.is_file(),
                        "checkpoint must be a regular file or directory"
                    );
                    if path.extension().is_none_or(|ext| ext != "safetensors") {
                        return Self::gguf(File::Local(path.clone()), spec);
                    }
                    ensure!(
                        path.file_name()
                            .is_some_and(|name| name == "model.safetensors"),
                        "select the checkpoint root or model.safetensors"
                    );
                    path.parent()
                        .filter(|dir| !dir.as_os_str().is_empty())
                        .unwrap_or(Path::new("."))
                };
                (Origin::Local(directory.into()), None)
            }
        };
        let explicit_gguf = selector.as_deref().is_some_and(|key| {
            Path::new(key)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("gguf"))
        });
        if !explicit_gguf && let Some(kind) = origin.kind()? {
            ensure!(
                !spec.has_companions() || kind == Kind::Phonon,
                "codec and voices companions require a Phonon model"
            );
            ensure!(
                selector
                    .as_deref()
                    .is_none_or(|s| s == "model.safetensors" && kind != Kind::Flux),
                "select the checkpoint root for this model"
            );
            return Ok(Self::Checkpoint(kind, origin, Some(spec)));
        }
        let Origin::Hub(repo) = origin else {
            anyhow::bail!("unrecognized model checkpoint");
        };
        Self::gguf(File::hub(repo.select("gguf", selector.as_deref())?), spec)
    }

    fn gguf(file: File, spec: &ModelSpec) -> Result<Self> {
        ensure!(
            !spec.has_companions(),
            "codec and voices companions require a Phonon model"
        );
        Ok(Self::Gguf(file))
    }

    fn peer(peer: StoredModel) -> Result<Self> {
        if let [asset] = peer.model.assets.as_slice()
            && asset.name == "weights"
        {
            let path = format!("{}.gguf", peer.model.content_id()?);
            return Ok(Self::Gguf(peer.file(&path, asset.object)));
        }
        let origin = Origin::Peer(peer);
        let kind = origin.kind()?.context("unrecognized peer checkpoint")?;
        Ok(Self::Checkpoint(kind, origin, None))
    }

    pub fn named(&self) -> Result<(ModelKind, String)> {
        fn gguf_kind(path: &Path) -> Result<ModelKind> {
            Ok(if qwen3::is_decision(path)? {
                ModelKind::Decision
            } else {
                ModelKind::Text
            })
        }
        Ok(match self {
            Self::Gguf(file) => {
                let kind = match file {
                    File::Local(path) => gguf_kind(path)?,
                    _ => gguf_kind(file.gguf(None)?.path.metadata())?,
                };
                let name = super::package::model_name(file.path())?.into();
                (kind, name)
            }
            Self::Lfm3Audio(_) => (
                ModelKind::AudioChat,
                super::package::model_name(Path::new(MAIN))?.into(),
            ),
            Self::Checkpoint(kind, origin, _) => (
                match kind {
                    native::Kind::Flux => ModelKind::Image,
                    native::Kind::Whisper => ModelKind::Transcription,
                    native::Kind::OmniVoice | native::Kind::Phonon | native::Kind::Mms => {
                        ModelKind::Speech
                    }
                },
                match origin {
                    Origin::Hub(repo) => repo.repo.id.rsplit('/').next().unwrap().into(),
                    Origin::Peer(peer) => peer.model.content_id()?.to_string(),
                    Origin::Local(path) => path
                        .canonicalize()?
                        .file_name()
                        .and_then(|name| name.to_str())
                        .context("checkpoint needs a UTF-8 directory name")?
                        .into(),
                },
            ),
        })
    }

    pub fn files(self) -> Result<ModelFiles> {
        Ok(match self {
            Self::Gguf(file) => {
                let mut files = ModelFiles::default();
                file.register(&mut files);
                files
            }
            Self::Lfm3Audio(pair) => ModelFiles {
                local: pair.into(),
                ..Default::default()
            },
            Self::Checkpoint(kind, origin, companions) => {
                native::Snapshot::open(origin, kind, companions)?.originals
            }
        })
    }
    pub fn resolve(self, store: Option<&DiskStore>) -> Result<Resolved> {
        Ok(match self {
            Self::Gguf(file) => Resolved::Gguf(file.gguf(store)?),
            Self::Lfm3Audio([main, projector]) => {
                let (weights, header, codebook) = hellas_store::content::file_content_with_range(
                    &projector,
                    super::lfm3_audio::codebook_range,
                )?;
                Resolved::Lfm3Audio(Arc::new(Pair {
                    main: File::Local(main).gguf(store)?,
                    projector: Gguf {
                        path: Arc::new(GgufPath {
                            source: projector,
                            header: None,
                        }),
                        header: Arc::new(header),
                        weights,
                    },
                    codebook,
                }))
            }
            Self::Checkpoint(kind, origin, companions) => Resolved::Native(
                kind,
                Arc::new(native::Snapshot::open(origin, kind, companions)?.resolve(store)?),
            ),
        })
    }
}

impl super::ModelPackage {
    /// Render from an existing Content connection, using its server-bound read authority.
    pub async fn open_peer(
        id: hellas_rpc::ContentId,
        store: impl hellas_store::content::ContentStore + 'static,
        evaluator: &str,
    ) -> Result<Self> {
        let dialect = super::renderer(evaluator)?;
        let peer = StoredModel::connect(id, store, None).await?;
        let resolved =
            tokio::task::spawn_blocking(move || Source::peer(peer)?.resolve(None)).await??;
        Self::open_resolved(&resolved, evaluator, dialect).await
    }
}

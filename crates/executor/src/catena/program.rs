use super::{compile, validate};
use catena_lang::{codegen::GpuDialect, runtime::RuntimeModule};
use hellas_rpc::{
    ContentId, ContentRef,
    protocol::invocation::{Limits, PreparedInvocation, compute::*},
};
use hellas_store::content::{LocalStore, Scope, ScopeKind, VerifiedReader};
use std::{collections::BTreeMap, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub struct BoundProgram {
    environment: Environment,
    module: RuntimeModule,
    manifest: ContentId,
}
impl BoundProgram {
    /// Open every asset through current pin policy before entering synchronous GPU code.
    /// These owned readers also authorize GPU cache hits.
    pub async fn open(
        content: &(LocalStore, Scope),
        prepared: &PreparedInvocation,
        limits: &Limits,
        evaluator: &str,
    ) -> Result<(
        Environment,
        Vec<String>,
        BTreeMap<ContentId, VerifiedReader>,
    )> {
        prepared.validate()?;
        let manifest = prepared.manifest();
        if prepared.request.retain != (content.0.retention() == hellas_rpc::Retention::Retain) {
            return Err("compute content retention differs from the signed request".into());
        }
        if manifest.application().evaluator() != evaluator
            || manifest.application().adaptor() != ADAPTOR
        {
            return Err("unsupported compute evaluator".into());
        }
        let root = if let ScopeKind::Work { closure, .. } = &content.1.kind {
            let object = closure
                .iter()
                .find(|object| object.id() == manifest.root())
                .copied()
                .ok_or("missing compute root reference")?;
            if object.bytes() > MAX_ENVIRONMENT_BYTES as u64 {
                return Err("compute root exceeds byte limit".into());
            }
            content
                .0
                .preflight(&content.1, object)
                .await?
                .ok_or("missing compute root")?
                .read_all(object, &content.0.ram_pool())
                .await?
        } else {
            hellas_channel::content::root(&content.0, &content.1, manifest.root()).await?
        };
        let environment = Environment::open(manifest, &root)?;
        let plan = Plan::from_canonical_bytes(prepared.input.parameters.as_bytes())?;
        let inputs = prepared
            .input
            .artifacts
            .iter()
            .map(|a| (a.name.clone(), ContentRef::for_bytes(a.bytes.as_bytes())))
            .collect();
        validate::preflight(&environment, &inputs, &plan, limits)?;
        let mut sources = Vec::new();
        for object in &environment.sources {
            let bytes = content
                .0
                .preflight(&content.1, *object)
                .await?
                .ok_or("missing compute source")?
                .read_all(*object, &content.0.ram_pool())
                .await?;
            sources.push(std::str::from_utf8(&bytes)?.to_owned());
        }
        let mut readers = BTreeMap::new();
        for asset in &environment.model.assets {
            let reader = content
                .0
                .preflight(&content.1, asset.object)
                .await?
                .ok_or("missing compute asset")?;
            readers.insert(asset.object.id(), reader);
        }
        Ok((environment, sources, readers))
    }
    pub fn compile_cancellable(
        environment: Environment,
        sources: Vec<String>,
        prepared: &PreparedInvocation,
        limits: &Limits,
        executable: &Path,
        cancel: &super::Cancellation,
        dialect: GpuDialect,
    ) -> Result<Self> {
        let module = compile::compile_cancellable(&sources, executable, cancel, dialect)?;
        Self::bind(environment, module, prepared, limits)
    }

    pub(crate) fn bind(
        environment: Environment,
        module: RuntimeModule,
        prepared: &PreparedInvocation,
        limits: &Limits,
    ) -> Result<Self> {
        let plan = Plan::from_canonical_bytes(prepared.input.parameters.as_bytes())?;
        let inputs = prepared
            .input
            .artifacts
            .iter()
            .map(|a| (a.name.clone(), ContentRef::for_bytes(a.bytes.as_bytes())))
            .collect();
        validate::validate(&module, &environment, &inputs, &plan, limits)?;
        Ok(Self {
            environment,
            module,
            manifest: prepared.manifest().content_id(),
        })
    }
    pub fn module(&self) -> &RuntimeModule {
        &self.module
    }
    pub fn environment(&self) -> &Environment {
        &self.environment
    }
    pub(crate) fn input(
        &self,
        prepared: &PreparedInvocation,
    ) -> Result<(Plan, BTreeMap<String, Vec<u8>>)> {
        prepared.validate()?;
        if prepared.request.execution_environment != self.manifest {
            return Err("prepared environment differs from compiled program".into());
        }
        let plan = Plan::from_canonical_bytes(prepared.input.parameters.as_bytes())?;
        let inputs = prepared
            .input
            .artifacts
            .iter()
            .map(|a| (a.name.clone(), a.bytes.0.clone()))
            .collect();
        Ok((plan, inputs))
    }
}

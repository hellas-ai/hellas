//! The daemon's single configuration document. Runtime credentials are write-only.
use hellas_attestation::{AppleAppId, AppleCdHash};
use hellas_auth::authority::ResourceId;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr, num::NonZeroUsize, path::PathBuf};
mod entries;
mod fetch;
mod resources;
pub use hellas_channel::model::acceptance::PaidAcceptance;
pub use resources::{Resource, ResourceKind};

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    #[serde(default)]
    pub listeners: BTreeMap<String, Listener>,
    #[serde(default)]
    pub backends: BTreeMap<String, Backend>,
    #[serde(default)]
    pub routes: Vec<hellas_gateway::Route>,
    #[serde(default)]
    pub resources: Vec<Resource>,
    #[serde(default)]
    pub machine: Option<hellas_authority::model::grant::configuration::ConfiguredBudget>,
    #[serde(default)]
    pub budgets: Vec<(
        ResourceId,
        hellas_authority::model::grant::configuration::ConfiguredBudget,
    )>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub execution: Execution,
}
/// Bounds for the shared local executor. Absent values retain native defaults.
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Execution {
    pub queue_capacity: Option<usize>,
    pub session_programs: Option<NonZeroUsize>,
    pub session_asset_bytes: Option<std::num::NonZeroU64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<hellas_executor::Native>,
}
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub requests_per_minute: Option<std::num::NonZeroU64>,
}
const fn default_http_zdr() -> bool {
    true
}
const fn default_http_require_auth() -> bool {
    true
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Listener {
    Http {
        bind: SocketAddr,
        #[serde(default = "default_http_zdr")]
        zdr: bool,
        /// Require a gateway bearer on every request. `false` is accepted only
        /// for a loopback bind, and then admits bearer-less requests whose Host
        /// is loopback and that carry no cross-origin browser `Origin`.
        #[serde(default = "default_http_require_auth")]
        require_auth: bool,
    },
    Iroh {
        port: u16,
        #[serde(default)]
        chain: Option<hellas_chain::genesis::CustomChainFile>,
        backends: Vec<String>,
    },
}
impl Listener {
    pub fn http(bind: SocketAddr) -> Self {
        Self::Http {
            bind,
            zdr: default_http_zdr(),
            require_auth: default_http_require_auth(),
        }
    }
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Backend {
    pub max_in_flight: NonZeroUsize,
    #[serde(flatten)]
    pub kind: BackendKind,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackendKind {
    Local {
        #[serde(default)]
        evaluator: Option<String>,
        #[serde(default)]
        content: Vec<PathBuf>,
    },
    Grant {
        /// Base64 access bundle, supplied once and retained privately in the journal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<String>,
        #[serde(default)]
        resource: Option<ResourceId>,
        #[serde(default)]
        evaluator: Option<String>,
        #[serde(default, with = "crate::assurance_name::AssuranceName")]
        assurance: hellas_rpc::Assurance,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_apple_app_id: Option<Vec<AppleAppId>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_apple_cdhash: Option<Vec<AppleCdHash>>,
    },
    Paid {
        provider: String,
        #[serde(default)]
        addresses: Vec<SocketAddr>,
        #[serde(default)]
        timeout_seconds: Option<u64>,
        #[serde(default)]
        chain: Option<hellas_chain::genesis::CustomChainFile>,
        max_price: u64,
        #[serde(default)]
        acceptance: Box<PaidAcceptance>,
        #[serde(default)]
        evaluator: Option<String>,
        #[serde(default, with = "crate::assurance_name::AssuranceName")]
        assurance: hellas_rpc::Assurance,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_apple_app_id: Option<Vec<AppleAppId>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_apple_cdhash: Option<Vec<AppleCdHash>>,
    },
    Fetch {
        service: String,
        method: String,
        upstream: Upstream,
    },
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Upstream {
    Http {
        allowed_hosts: Vec<String>,
        #[serde(default)]
        plain_http_hosts: Vec<String>,
        #[serde(default)]
        allow_private_addresses: bool,
        #[serde(default)]
        credentials: Vec<Credential>,
        /// The operations this backend's credentials serve its own gateway.
        /// Without it the backend is generic egress and sends no credential.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource: Option<hellas_fetch::HttpResource>,
    },
}
/// The value of one header that signed operations at `origin` replace.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    #[serde(default = "web_pki")]
    pub trust_roots: hellas_fetch::HttpTrustRoots,
    pub origin: String,
    pub header_name: String,
    /// A literal `secret` is write-only: it is kept in the private journal.
    #[serde(flatten)]
    pub source: hellas_providers::HttpSecretConfig,
}

impl Document {
    /// Keys are inputs only. The redacted copy is the persisted echo and Watch document.
    pub fn redacted(
        &self,
    ) -> (
        Self,
        hellas_authority::model::grant::configuration::ConfigurationSecrets,
    ) {
        let mut document = self.clone();
        let mut secrets =
            hellas_authority::model::grant::configuration::ConfigurationSecrets::default();
        document.secrets(|backend, slot, secret| {
            if let Some(value) = secret.take() {
                secrets
                    .0
                    .entry(backend.into())
                    .or_default()
                    .insert(slot.into(), value);
            }
        });
        (document, secrets)
    }

    /// Omitted credentials survive only when the redacted entry is unchanged,
    /// apart from the operations it serves: publishing a model on an upstream
    /// adds it to those operations but leaves the credentials where they were.
    pub fn retain_secrets(&mut self, previous: &Self) {
        let (old, mut secrets) = previous.redacted();
        let mut next = self.redacted().0;
        for (id, backend) in &mut next.backends {
            let Some(old_backend) = old.backends.get(id) else {
                continue;
            };
            if let (
                BackendKind::Fetch {
                    upstream:
                        Upstream::Http {
                            resource: Some(before),
                            ..
                        },
                    ..
                },
                BackendKind::Fetch {
                    upstream:
                        Upstream::Http {
                            resource: Some(after),
                            ..
                        },
                    ..
                },
            ) = (&old_backend.kind, &mut backend.kind)
            {
                for (old_op, new_op) in before.operations.iter().zip(&mut after.operations) {
                    if let Some(published) = new_op.listed_models()
                        && !published.is_empty()
                        && old_op
                            .listed_models()
                            .unwrap_or_default()
                            .iter()
                            .all(|m| published.contains(m))
                    {
                        new_op.models.clone_from(&old_op.models);
                    }
                }
            }
        }
        secrets
            .0
            .retain(|id, _| next.backends.get(id) == old.backends.get(id));
        self.restore_secrets(&secrets);
    }

    /// A configuration from a remote caller carries credential values, never
    /// references to what the node holds: an environment variable, secret
    /// store entry, key file or sign-in is accepted only when it is the
    /// credential already at the same backend and position, as the node's
    /// own configuration set it.
    pub fn refuse_new_references(&self, current: &Self) -> Result<(), &'static str> {
        fn credentials<'d>(document: &'d Document, id: &str) -> &'d [Credential] {
            match document.backends.get(id).map(|backend| &backend.kind) {
                Some(BackendKind::Fetch {
                    upstream: Upstream::Http { credentials, .. },
                    ..
                }) => credentials,
                _ => &[],
            }
        }
        for id in self.backends.keys() {
            let held = credentials(current, id);
            for (index, credential) in credentials(self, id).iter().enumerate() {
                let source = &credential.source;
                let reference = source.secret_env.is_some()
                    || source.secret_store.is_some()
                    || source.key_file.is_some()
                    || source.oauth.is_some();
                if reference && held.get(index) != Some(credential) {
                    return Err(
                        "remote configuration may carry credential values, not references to the node's credentials",
                    );
                }
            }
        }
        Ok(())
    }

    /// Reconstitute the persisted document from its accompanying secret record.
    pub fn restore_secrets(
        &mut self,
        stored: &hellas_authority::model::grant::configuration::ConfigurationSecrets,
    ) {
        self.secrets(|backend, slot, secret| {
            if secret.is_none() {
                *secret = stored
                    .0
                    .get(backend)
                    .and_then(|values| values.get(slot))
                    .cloned();
            }
        });
    }

    fn secrets(&mut self, mut visit: impl FnMut(&str, &str, &mut Option<String>)) {
        for (id, backend) in &mut self.backends {
            match &mut backend.kind {
                BackendKind::Grant { access, .. } => visit(id, "access", access),
                BackendKind::Fetch {
                    upstream: Upstream::Http { credentials, .. },
                    ..
                } => {
                    for (index, credential) in credentials.iter_mut().enumerate() {
                        visit(id, &index.to_string(), &mut credential.source.secret);
                    }
                }
                _ => {}
            }
        }
    }

    pub fn validate(&self) -> Result<(), crate::daemon::Error> {
        if let Some(native) = &self.execution.native {
            if !cfg!(feature = "compute") {
                return Err("execution.native requires the compute build".into());
            }
            if (!native.compile && native.stores.is_empty())
                || native.stores.iter().any(|p| !p.is_absolute())
            {
                return Err("execution.native requires absolute store paths and at least one store when compilation is disabled".into());
            }
        }
        if let Some(queued) = self.execution.queue_capacity {
            hellas_executor::ExecutorSpawnConfig::capacity_total(1, queued)
                .map_err(|error| format!("execution.queue_capacity: {error}"))?;
        }
        // One provider enrollment owns one transport identity and set of paid journals.
        if self
            .listeners
            .values()
            .filter(|listener| matches!(listener, Listener::Iroh { .. }))
            .count()
            > 1
        {
            return Err("a daemon has one iroh provider identity".into());
        }
        if self
            .backends
            .keys()
            .chain(self.listeners.keys())
            .any(|id| id.is_empty() || id.len() > 64)
        {
            return Err("invalid listener or backend id".into());
        }
        if self
            .backends
            .values()
            .any(|backend| backend.max_in_flight.get() > tokio::sync::Semaphore::MAX_PERMITS)
        {
            return Err("backend capacity exceeds the runtime limit".into());
        }
        for (id, backend) in &self.backends {
            if let BackendKind::Fetch {
                upstream:
                    Upstream::Http {
                        credentials,
                        resource,
                        ..
                    },
                ..
            } = &backend.kind
            {
                for (index, credential) in credentials.iter().enumerate() {
                    if credentials[..index].iter().any(|other| {
                        other.origin == credential.origin
                            && other.header_name == credential.header_name
                    }) {
                        return Err("two HTTP credentials for one origin and header".into());
                    }
                }
                if let Some(resource) = resource {
                    resource.validate().map_err(|error| {
                        format!("invalid HTTP upstream resource for backend {id}: {error}")
                    })?;
                    Upstream::validate_credentials(id, resource, credentials)?;
                }
            }
        }
        if self.listeners.values().any(|listener| {
            matches!(listener, Listener::Http { bind, require_auth: false, .. } if !bind.ip().is_loopback())
        }) {
            return Err("an HTTP listener without authentication must bind a loopback address".into());
        }
        for listener in self.listeners.values() {
            if let Listener::Iroh { backends, .. } = listener {
                let mut ids = std::collections::BTreeSet::new();
                for id in backends {
                    if !ids.insert(id) {
                        return Err("duplicate iroh backend".into());
                    }
                    match &self.backends.get(id).ok_or("unknown iroh backend")?.kind {
                        BackendKind::Local { .. } | BackendKind::Fetch { .. } => {}
                        _ => {
                            return Err("iroh listeners only serve local and fetch backends".into());
                        }
                    }
                }
            }
        }
        if let Some(backends) = self.listeners.values().find_map(|listener| match listener {
            Listener::Iroh { backends, .. } => Some(backends),
            _ => None,
        }) {
            for resource in &self.resources {
                if !backends.contains(&resource.backend) {
                    return Err("resource has no backend allowed by the iroh listener".into());
                }
            }
        }
        Ok(())
    }

    /// Runtime aliases are resolved before checking an iroh listener's exact keys.
    pub fn validate_resolved(
        &self,
        resolved: &[hellas_gateway::BackendInfo],
    ) -> Result<(), &'static str> {
        for listener in self.listeners.values() {
            let Listener::Iroh { backends, .. } = listener else {
                continue;
            };
            let mut keys = std::collections::BTreeSet::new();
            for id in backends {
                let key = match &self.backends[id].kind {
                    // A local backend without a GPU registers no evaluator and serves nothing.
                    BackendKind::Local { .. } => {
                        let Some(evaluator) =
                            hellas_gateway::BackendInfo::evaluator_for(resolved, id)
                        else {
                            continue;
                        };
                        ("compute", evaluator, "")
                    }
                    BackendKind::Fetch {
                        service, method, ..
                    } => ("fetch", service.as_str(), method.as_str()),
                    _ => return Err("iroh listeners only serve local and fetch backends"),
                };
                if !keys.insert(key) {
                    return Err("ambiguous iroh invocation key");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

fn web_pki() -> hellas_fetch::HttpTrustRoots {
    hellas_fetch::HttpTrustRoots::WebPki
}

use super::*;
use hellas_admission::Revision;
use hellas_admission::{Pricing, UnitPrice};
use hellas_auth::Digest;
use hellas_authority::model::grant::{
    configuration::{ConfiguredBudget, NodeConfiguration},
    records::{ConfigChange, GrantPolicy},
};
use hellas_client::model::ModelSpec;
use hellas_fetch::HttpResource;
use hellas_rpc::protocol::invocation::{Admission, InvocationPolicy, Limits, Match};

/// Operator terms for a named resource. Core derives the executable policy and
/// the authority journal assigns its revision at commit.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub name: String,
    pub backend: String,
    pub resource: ResourceId,
    pub account: ResourceId,
    #[serde(default)]
    pub config_change: ConfigChange,
    #[serde(default)]
    pub rates: Option<Vec<UnitPrice>>,
    #[serde(default = "job_millis")]
    pub max_job_millis: std::num::NonZeroU64,
    pub kind: ResourceKind,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResourceKind {
    Model {
        package: ModelSpec,
        /// When omitted, derive the exact programs and setup entries from the package.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rules: Option<Vec<Match>>,
    },
    Http {
        http: HttpResource,
    },
}

fn job_millis() -> std::num::NonZeroU64 {
    std::num::NonZeroU64::new(300_000).unwrap()
}
fn id(domain: &str, name: &str) -> ResourceId {
    ResourceId(Digest::hash(
        format!("hellas.daemon.{domain}.v1:{name}").as_bytes(),
    ))
}
impl Resource {
    pub fn new(name: String, backend: String, kind: ResourceKind) -> Self {
        Self {
            resource: id("resource", &name),
            account: id("account", &backend),
            name,
            backend,
            kind,
            config_change: Default::default(),
            rates: None,
            max_job_millis: job_millis(),
        }
    }
}
impl Document {
    /// All native packages and the backends that serve them, from routes and grants alike.
    pub(crate) fn model_bindings(&self) -> impl Iterator<Item = (&ModelSpec, &String)> {
        let routes = self
            .routes
            .iter()
            .filter_map(|r| Some((r.model_package()?.1, &r.backends)));
        routes
            .flat_map(|(spec, ids)| ids.iter().map(move |id| (spec, id)))
            .chain(self.resources.iter().filter_map(|r| match &r.kind {
                ResourceKind::Model { package, .. } => Some((package, &r.backend)),
                _ => None,
            }))
    }

    pub(crate) fn model_evaluators(
        &self,
        info: &[hellas_gateway::BackendInfo],
    ) -> BTreeMap<ModelSpec, std::collections::BTreeSet<String>> {
        let mut requested = BTreeMap::new();
        for (spec, id) in self.model_bindings() {
            let evaluators: &mut std::collections::BTreeSet<_> =
                requested.entry(spec.clone()).or_default();
            evaluators
                .extend(hellas_gateway::BackendInfo::evaluator_for(info, id).map(str::to_owned));
        }
        requested
    }

    #[cfg(any(test, feature = "integration-tests"))]
    pub(crate) async fn configuration_for_test(
        &self,
        info: &[hellas_gateway::BackendInfo],
    ) -> Result<NodeConfiguration, crate::daemon::Error> {
        let mut models = hellas_gateway::router::Models::new();
        for (path, evaluators) in self.model_evaluators(info) {
            let packages = path.open_many(evaluators, None).await?;
            models.insert(path, Ok(packages));
        }
        self.configuration(info, &models)
    }

    pub(crate) fn configuration(
        &self,
        backends: &[hellas_gateway::BackendInfo],
        models: &hellas_gateway::router::Models,
    ) -> Result<NodeConfiguration, crate::daemon::Error> {
        let mut inputs = self.resources.clone();
        for (id, backend) in &self.backends {
            if inputs.iter().any(|r| r.backend == *id)
                || !self
                    .listeners
                    .values()
                    .any(|l| matches!(l, Listener::Iroh { backends, .. } if backends.contains(id)))
            {
                continue;
            }
            match &backend.kind {
                BackendKind::Local { .. } => {
                    for route in self.routes.iter().filter(|r| r.backends.contains(id)) {
                        if let Some((model, package)) = route.model_package() {
                            let mut resource = Resource::new(
                                model.to_owned(),
                                id.clone(),
                                ResourceKind::Model {
                                    package: package.clone(),
                                    rules: None,
                                },
                            );
                            resource.rates = Some(vec![]);
                            resource.max_job_millis = std::num::NonZeroU64::new(900_000).unwrap();
                            inputs.push(resource);
                        }
                    }
                }
                // An upstream sells the operations it serves its own gateway.
                BackendKind::Fetch {
                    upstream:
                        Upstream::Http {
                            resource: Some(http),
                            ..
                        },
                    ..
                } => {
                    let mut resource = Resource::new(
                        id.clone(),
                        id.clone(),
                        ResourceKind::Http { http: http.clone() },
                    );
                    resource.rates = Some(vec![]);
                    resource.max_job_millis = std::num::NonZeroU64::new(86_400_000).unwrap();
                    inputs.push(resource);
                }
                BackendKind::Fetch { .. }
                | BackendKind::Grant { .. }
                | BackendKind::Paid { .. } => {}
            }
        }
        let mut resources = Vec::with_capacity(inputs.len());
        let mut accounts: BTreeMap<_, _> = self.budgets.iter().cloned().collect();
        if accounts.len() != self.budgets.len() {
            return Err("duplicate account budget".into());
        }
        for (index, input) in inputs.into_iter().enumerate() {
            let backend = self
                .backends
                .get(&input.backend)
                .ok_or("resource backend is missing")?;
            resources.push(input.policy(
                backend,
                backends,
                models,
                index >= self.resources.len(),
            )?);
            accounts.entry(input.account).or_insert(ConfiguredBudget {
                max_in_flight: u16::try_from(backend.max_in_flight.get())?.try_into()?,
                limits: vec![],
            });
        }
        accounts.retain(|id, _| resources.iter().any(|p| p.account == *id));
        let machine = self.machine.clone().or_else(|| {
            (!resources.is_empty()).then(|| ConfiguredBudget {
                max_in_flight: std::num::NonZeroU16::new(64).unwrap(),
                limits: vec![],
            })
        });
        Ok(NodeConfiguration::new(machine, accounts, resources)?)
    }
}
impl Resource {
    /// Derive the signed resource terms for one explicitly configured Fetch backend.
    pub fn fetch_policy(&self, backend: &Backend) -> Result<GrantPolicy, crate::daemon::Error> {
        if !matches!(backend.kind, BackendKind::Fetch { .. }) {
            return Err("expected a Fetch backend".into());
        }
        self.policy(backend, &[], &Default::default(), false)
    }
    fn policy(
        &self,
        backend: &Backend,
        backends: &[hellas_gateway::BackendInfo],
        models: &hellas_gateway::router::Models,
        model_route: bool,
    ) -> Result<GrantPolicy, crate::daemon::Error> {
        let (invocation_policy, backend_evaluator) = match (&self.kind, &backend.kind) {
            (ResourceKind::Model { package, rules }, BackendKind::Local { .. }) => {
                let evaluator = hellas_gateway::BackendInfo::evaluator_for(backends, &self.backend)
                    .ok_or("local backend has no evaluator")?;
                let package = models
                    .get(package)
                    .ok_or("model was not prepared")?
                    .as_ref()
                    .map_err(|error| error.clone())?
                    .get(evaluator)
                    .ok_or("model evaluator was not prepared")?;
                let admissions = match rules {
                    Some(rules) => {
                        if rules.len()
                            > hellas_rpc::protocol::invocation::policy::MAX_COMPUTE_PROGRAMS
                        {
                            return Err("too many model resource rules".into());
                        }
                        rules.iter().cloned().map(Admission::Compute).collect()
                    }
                    None => package.compute_admissions()?,
                };
                (
                    InvocationPolicy {
                        admissions,
                        limits: Limits {
                            max_upload_bytes: 8 << 20,
                            max_output_bytes: 4 << 20,
                            max_steps: 4096,
                            execution_timeout_ms: self.max_job_millis.get(),
                        },
                    },
                    Some(evaluator.to_owned()),
                )
            }
            (
                ResourceKind::Http { http },
                BackendKind::Fetch {
                    upstream:
                        Upstream::Http {
                            credentials,
                            plain_http_hosts,
                            ..
                        },
                    ..
                },
            ) => {
                if !Upstream::credentials_cover(http, credentials) {
                    return Err(
                        "an HTTP resource replaces a header its backend has no credential for"
                            .into(),
                    );
                }
                // Plain HTTP reaches only hosts the owner names.
                let host = url::Url::parse(&http.origin)?
                    .host_str()
                    .map(str::to_owned)
                    .unwrap_or_default();
                if http.tls.is_none() && !plain_http_hosts.contains(&host) {
                    return Err(format!(
                        "plain HTTP resource host {host} is not one of its backend's plain_http_hosts"
                    )
                    .into());
                }
                let mut policy = backend.fetch_policy()?;
                let body_bytes = hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES as u32;
                let prepared_bytes = hellas_rpc::fetch::prepared_input_bytes(body_bytes);
                if !model_route {
                    policy.limits = Limits {
                        max_upload_bytes: u64::from(prepared_bytes),
                        max_output_bytes: 4 << 20,
                        max_steps: 1,
                        execution_timeout_ms: self.max_job_millis.get(),
                    };
                }
                for admission in &mut policy.admissions {
                    if let Admission::Fetch { admission } = admission {
                        if !model_route {
                            admission.limits =
                                hellas_rpc::protocol::invocation::fetch::FetchLimits {
                                    max_request_body_bytes: body_bytes,
                                    max_output_events: hellas_rpc::fetch::MAX_FETCH_OUTPUT_EVENTS
                                        as u32,
                                    max_spool_bytes: 8 << 20,
                                    max_encoded_result_frame: 4 << 20,
                                    max_encoded_prepared_input: prepared_bytes,
                                };
                        }
                        admission.resource = Some(Box::new(
                            hellas_rpc::protocol::invocation::fetch::SharedResource {
                                resource: self.resource,
                                terms: http.clone(),
                            },
                        ));
                    }
                }
                (policy, None)
            }
            _ => return Err("resource and backend protocols disagree".into()),
        };
        let policy = GrantPolicy {
            resource: self.resource,
            account: self.account,
            revision: Revision(1),
            name: self.name.clone(),
            config_change: self.config_change,
            invocation_policy,
            backend_evaluator,
            pricing: Pricing {
                revision: Revision(1),
                rates: self.rates.clone(),
            },
        };
        policy.validate()?;
        Ok(policy)
    }
}

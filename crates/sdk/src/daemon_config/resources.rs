use super::*;
use hellas_auth::{Digest, authority::Revision};
use hellas_authority::model::grant::{
    configuration::{ConfiguredBudget, NodeConfiguration},
    pricing::{Pricing, UnitPrice},
    records::{ConfigChange, GrantPolicy},
    resource::{AccountingProfile, HttpResource, PathModelPolicy},
};
use hellas_client::model::ModelSpec;
use hellas_gateway::Presentation;
use hellas_rpc::protocol::invocation::responses::ResponsesResource;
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
    Responses {
        responses: ResponsesResource,
        #[serde(default)]
        limits: ResponsesLimits,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponsesLimits {
    pub max_request_body_bytes: std::num::NonZeroU32,
    pub max_output_events: std::num::NonZeroU32,
}

impl Default for ResponsesLimits {
    fn default() -> Self {
        Self {
            max_request_body_bytes: std::num::NonZeroU32::new(64 << 10).unwrap(),
            max_output_events: std::num::NonZeroU32::new(4096).unwrap(),
        }
    }
}

fn account_backed(http: &HttpResource, credentials: &[Credential]) -> bool {
    credentials.iter().any(|credential| {
        credential.allowed_origins.contains(&http.origin)
            && credential.allowed_paths.iter().any(|scope| {
                http.paths
                    .iter()
                    .any(|path| hellas_rpc::http_fetch::path::overlaps(scope, path))
            })
            && credential
                .allowed_methods
                .iter()
                .any(|method| http.methods.contains(method))
    })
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
                BackendKind::Fetch {
                    upstream: Upstream::Http { credentials, .. },
                    ..
                } => {
                    let mut resource: Option<HttpResource> = None;
                    for route in &self.routes {
                        let Presentation::Http { targets } = &route.presentation else {
                            continue;
                        };
                        let Some(target) = targets.get(id) else {
                            continue;
                        };
                        let Some(models) = &target.route.models else {
                            continue;
                        };
                        let url = url::Url::parse(&target.route.url)?;
                        let tls = target.route.validate()?.tls;
                        let http = resource.get_or_insert_with(|| HttpResource {
                            queries: Default::default(),
                            origin: url.origin().ascii_serialization(),
                            paths: vec![],
                            methods: vec!["POST".into()],
                            account_backed: false,
                            tls,
                            accounting: AccountingProfile::None,
                            max_output_tokens: 0,
                            max_response_bytes: target.route.max_response_bytes,
                            model_policy: Some(vec![]),
                        });
                        if url.origin().ascii_serialization() != http.origin {
                            return Err("model upstream routes have different origins".into());
                        }
                        let policies =
                            http.model_policy.as_mut().ok_or("missing model policies")?;
                        if let Some(policy) = policies.iter_mut().find(|p| p.path == url.path()) {
                            for model in models {
                                if !policy.models.contains(model) {
                                    policy.models.push(model.clone());
                                }
                            }
                        } else {
                            http.paths.push(url.path().into());
                            policies.push(PathModelPolicy {
                                path: url.path().into(),
                                models: models.clone(),
                            });
                        }
                    }
                    if let Some(mut http) = resource {
                        http.account_backed = account_backed(&http, credentials);
                        let mut resource =
                            Resource::new(id.clone(), id.clone(), ResourceKind::Http { http });
                        resource.rates = Some(vec![]);
                        resource.max_job_millis = std::num::NonZeroU64::new(86_400_000).unwrap();
                        inputs.push(resource);
                    }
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
        let (invocation_policy, backend_evaluator, http, responses) = match (
            &self.kind,
            &backend.kind,
        ) {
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
                    None,
                    None,
                )
            }
            (kind, BackendKind::Fetch { upstream, .. }) => {
                let (http, responses) = match (kind, upstream) {
                    (
                        ResourceKind::Http { http },
                        Upstream::Http {
                            credentials,
                            plain_http_hosts,
                            ..
                        },
                    ) => {
                        if http.account_backed != account_backed(http, credentials) {
                            return Err(
                                "HTTP account_backed disagrees with backend credential scopes"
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
                        (Some(http.clone()), None)
                    }
                    (
                        ResourceKind::Responses { responses, limits },
                        Upstream::OpenaiResponses { .. } | Upstream::ExternalResponses { .. },
                    ) => (None, Some((responses, limits))),
                    _ => return Err("resource and backend protocols disagree".into()),
                };
                let mut policy = backend.fetch_policy()?;
                if !model_route {
                    let limits = responses.map(|(_, limits)| *limits).unwrap_or_default();
                    let body_bytes = limits.max_request_body_bytes.get();
                    if body_bytes as usize > hellas_rpc::fetch::MAX_FETCH_REQUEST_BODY_BYTES {
                        return Err("request body limit exceeds the Fetch protocol maximum".into());
                    }
                    if limits.max_output_events.get() as usize
                        > hellas_rpc::fetch::MAX_FETCH_OUTPUT_EVENTS
                    {
                        return Err("event limit exceeds the Fetch protocol maximum".into());
                    }
                    // Each output token can stream as an event; a cap above the
                    // event limit lets an ordinary long answer end as a failure.
                    if let Some((responses, _)) = responses
                        && responses.max_output_tokens > limits.max_output_events.get()
                    {
                        return Err(
                            "Responses output-token cap exceeds the streamed event limit".into(),
                        );
                    }
                    // The signed request envelope encodes its payload as CBOR
                    // integers (up to two bytes per octet), plus signatures,
                    // route, manifest and canonical invocation policy.
                    let prepared_bytes = if responses.is_some() {
                        2 * body_bytes + (64 << 10)
                    } else {
                        128 << 10
                    };
                    policy.limits = Limits {
                        max_upload_bytes: u64::from(prepared_bytes),
                        max_output_bytes: if responses.is_some() {
                            1 << 20
                        } else {
                            4 << 20
                        },
                        max_steps: 1,
                        execution_timeout_ms: self.max_job_millis.get(),
                    };
                    for admission in &mut policy.admissions {
                        if let Admission::Fetch { admission } = admission {
                            admission.limits =
                                hellas_rpc::protocol::invocation::fetch::FetchLimits {
                                    max_request_body_bytes: body_bytes,
                                    max_output_events: limits.max_output_events.get(),
                                    max_spool_bytes: if responses.is_some() {
                                        4 << 20
                                    } else {
                                        8 << 20
                                    },
                                    max_encoded_result_frame: 4 << 20,
                                    max_encoded_prepared_input: prepared_bytes,
                                };
                        }
                    }
                }
                (
                    policy,
                    None,
                    http,
                    responses.map(|(resource, _)| resource.clone()),
                )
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
            http,
            responses,
            pricing: Pricing {
                revision: Revision(1),
                rates: self.rates.clone(),
            },
        };
        policy.validate()?;
        Ok(policy)
    }
}

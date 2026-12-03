use super::{BackendKind, Upstream};
use crate::{Backend, FetchRoute, FetchRouteEntry, FetchRouteRegistry};
use commonware_runtime::Supervisor as _;
use hellas_executor::ExecutorSpawnConfig;
use hellas_rpc::protocol::invocation::{
    Admission, InvocationPolicy, Limits,
    fetch::{FetchAdmission, FetchLimits, FetchRoutePolicy},
};
use std::sync::Arc;

impl super::Backend {
    pub fn fetch_policy(&self) -> Result<InvocationPolicy, crate::daemon::Error> {
        let BackendKind::Fetch {
            service,
            method,
            upstream,
        } = &self.kind
        else {
            return Err("not a Fetch backend".into());
        };
        let contract = match upstream {
            Upstream::Http { .. } => hellas_rpc::FetchContract::http()?,
            Upstream::OpenaiResponses { .. } => {
                hellas_adaptors::openai::responses::fetch::responses_contract()?
            }
        };
        let (fetch_limits, max_output_bytes) = match upstream {
            Upstream::Http { .. } => hellas_rpc::http_fetch::response_bounds()?,
            Upstream::OpenaiResponses { .. } => (
                FetchLimits {
                    max_request_body_bytes: hellas_rpc::fetch::MAX_FETCH_REQUEST_BODY_BYTES as u32,
                    max_output_events: 65536,
                    max_spool_bytes: hellas_rpc::http_fetch::MAX_HTTP_RESPONSE_BYTES as u64,
                    max_encoded_result_frame: hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES
                        as u32,
                    max_encoded_prepared_input:
                        hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES as u32,
                },
                hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES as u64,
            ),
        };
        Ok(InvocationPolicy {
            admissions: vec![Admission::Fetch {
                admission: FetchAdmission {
                    contract,
                    route: FetchRoutePolicy::sealed_route(service, method)?,
                    limits: fetch_limits,
                },
            }],
            limits: Limits {
                max_upload_bytes: hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES as u64,
                max_output_bytes,
                max_steps: 1,
                execution_timeout_ms: 86_400_000,
            },
        })
    }
    pub async fn open_fetch(
        &self,
        signer: Arc<hellas_auth::ProducerSigningKey>,
        context: commonware_runtime::tokio::Context,
    ) -> Result<Backend, Box<dyn std::error::Error + Send + Sync>> {
        let BackendKind::Fetch {
            service,
            method,
            upstream,
        } = &self.kind
        else {
            return Err("not a Fetch backend".into());
        };
        let executor = context.child("executor");
        let entry = upstream.entry(context)?;
        let policy = self.fetch_policy()?;
        let mut routes = FetchRouteRegistry::new();
        routes.register(FetchRoute::new(service, method), entry)?;
        let mut config = ExecutorSpawnConfig::new(signer, routes);
        config.fetch_max_in_flight = self.max_in_flight.get();
        config.fetch_queue_capacity = 0;
        Ok(Backend::fetch(
            hellas_executor::Executor::spawn_configured(config, executor).await?,
            policy,
        ))
    }
}

impl Upstream {
    fn entry(
        &self,
        context: commonware_runtime::tokio::Context,
    ) -> Result<FetchRouteEntry, Box<dyn std::error::Error + Send + Sync>> {
        let capabilities = Default::default();
        Ok(match self {
            Self::Http {
                allowed_hosts,
                plain_http_hosts,
                allow_private_addresses,
                credentials,
            } => {
                let credentials = credentials
                    .iter()
                    .map(|credential| {
                        Ok(hellas_providers::HttpCredential {
                            allowed_origins: credential.allowed_origins.clone(),
                            allowed_paths: credential.allowed_paths.clone(),
                            allowed_methods: credential.allowed_methods.clone(),
                            trust_roots: credential.trust_roots.clone(),
                            header_name: credential.header_name.clone(),
                            header_value: hellas_providers::HttpSecret::Value(
                                credential
                                    .secret
                                    .clone()
                                    .ok_or("missing upstream credential")?,
                            ),
                        })
                    })
                    .collect::<Result<_, Box<dyn std::error::Error + Send + Sync>>>()?;
                FetchRouteEntry::new(
                    Arc::new(hellas_providers::HttpFetchProvider::new(
                        hellas_providers::HttpEgressPolicy {
                            allowed_hosts: allowed_hosts.clone(),
                            plain_http_hosts: plain_http_hosts.clone(),
                            allow_private_addresses: *allow_private_addresses,
                        },
                        credentials,
                        context,
                    )?),
                    Arc::new(hellas_providers::HttpFetchAdaptorFactory::new()?),
                    capabilities,
                )?
            }
            Self::OpenaiResponses { secret } => FetchRouteEntry::new(
                Arc::new(hellas_providers::OpenAiResponsesFetchProvider::with_bearer(
                    secret.as_deref().ok_or("missing upstream credential")?,
                    context,
                )?),
                Arc::new(
                    hellas_adaptors::openai::responses::fetch::OpenAiResponsesAdaptorFactory::new(
                    )?,
                ),
                capabilities,
            )?,
        })
    }
}

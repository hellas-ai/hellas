use super::{BackendKind, Upstream};
use crate::{Backend, FetchRoute, FetchRouteEntry, FetchRouteRegistry};
use commonware_runtime::Supervisor as _;
use hellas_executor::ExecutorSpawnConfig;
use hellas_rpc::protocol::invocation::{
    Admission, InvocationPolicy, Limits,
    fetch::{FetchAdmission, FetchRoutePolicy, SharedResource},
};
use std::sync::Arc;

impl super::Backend {
    /// The policy this backend serves its own gateway: its upstream's
    /// operations when it has credentials for them, else generic egress.
    pub fn fetch_policy(&self) -> Result<InvocationPolicy, crate::daemon::Error> {
        let BackendKind::Fetch {
            service,
            method,
            upstream: Upstream::Http { resource, .. },
        } = &self.kind
        else {
            return Err("not a Fetch backend".into());
        };
        let (limits, max_output_bytes) = hellas_rpc::http_fetch::response_bounds()?;
        let resource = resource.as_ref().map(|terms| {
            Box::new(SharedResource {
                resource: hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(
                    format!("hellas.daemon.upstream.v1:{service}/{method}").as_bytes(),
                )),
                terms: terms.clone(),
            })
        });
        Ok(InvocationPolicy {
            admissions: vec![Admission::Fetch {
                admission: FetchAdmission {
                    resource,
                    contract: hellas_rpc::FetchContract::http()?,
                    route: FetchRoutePolicy::sealed_route(service, method)?,
                    limits,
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
    ) -> Result<Backend, crate::daemon::Error> {
        let BackendKind::Fetch {
            service,
            method,
            upstream,
        } = &self.kind
        else {
            return Err("not a Fetch backend".into());
        };
        let executor = context.child("executor");
        let policy = self.fetch_policy()?;
        let route = FetchRoute::new(service, method);
        let entry = upstream.entry(context)?;
        let mut routes = FetchRouteRegistry::new();
        routes.register(route, entry)?;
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
    /// Every header an operation replaces has a credential at its origin.
    pub(super) fn validate_credentials(
        backend: &str,
        resource: &hellas_fetch::HttpResource,
        credentials: &[super::Credential],
    ) -> Result<(), crate::daemon::Error> {
        for operation in &resource.operations {
            for name in &operation.replace {
                if !credentials.iter().any(|credential| {
                    credential.origin == resource.origin
                        && credential.header_name == *name
                        && resource
                            .tls
                            .as_ref()
                            .is_some_and(|tls| credential.trust_roots == tls.roots)
                }) {
                    return Err(format!(
                        "backend {backend}, {} {}: no credential for {name} matches the origin and trust roots",
                        operation.method, operation.path
                    ).into());
                }
            }
        }
        Ok(())
    }

    fn entry(
        &self,
        context: commonware_runtime::tokio::Context,
    ) -> Result<FetchRouteEntry, crate::daemon::Error> {
        let Self::Http {
            allowed_hosts,
            plain_http_hosts,
            silence_timeout_seconds,
            allow_private_addresses,
            credentials,
            ..
        } = self;
        let credentials = credentials
            .iter()
            .map(|credential| {
                Ok(hellas_providers::HttpCredential {
                    origin: credential.origin.clone(),
                    trust_roots: credential.trust_roots.clone(),
                    header_name: credential.header_name.clone(),
                    header_value: credential.source.clone().into_secret()?,
                })
            })
            .collect::<Result<_, Box<dyn std::error::Error + Send + Sync>>>()?;
        Ok(FetchRouteEntry::new(
            Arc::new(
                hellas_providers::HttpFetchProvider::new(
                    hellas_providers::HttpEgressPolicy {
                        allowed_hosts: allowed_hosts.clone(),
                        plain_http_hosts: plain_http_hosts.clone(),
                        allow_private_addresses: *allow_private_addresses,
                    },
                    credentials,
                    context,
                )?
                .with_silence_timeout_seconds(*silence_timeout_seconds),
            ),
            Arc::new(hellas_providers::HttpFetchAdaptorFactory::new()?),
        )?)
    }
}

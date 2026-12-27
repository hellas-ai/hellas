use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;

use crate::fetch_policy::FetchRoute;
use crate::fetch_projection::FetchAdaptorFactory;
use crate::fetch_provider::FetchProvider;
use hellas_rpc::ContentId;

/// The route table: the single source of fetch dispatch truth.
///
/// A route maps `(service, method, execution_environment)` — the pair and
/// manifest a caller commits to in the input transcript — to a provider driver
/// and trusted adaptor. Keying by exact manifest lets an upgraded provider keep
/// serving live channels negotiated under a prior HTTP adaptor version (e.g.
/// `http-0.0.3`) beside new offers (`http-0.0.4`) while still rejecting any
/// unregistered manifest. Providers never inspect `service`/`method`; they only
/// receive requests for the route they were registered under. The adaptor
/// supplies its own trusted execution-environment commitment, so a route cannot
/// advertise a different implementation or config.
#[derive(Clone, Default)]
pub struct FetchRouteRegistry {
    routes: HashMap<(FetchRoute, ContentId), FetchRouteEntry>,
}

#[derive(Clone)]
pub struct FetchRouteEntry {
    execution_environment: ContentId,
    pub(crate) provider: Arc<dyn FetchProvider>,
    pub(crate) adaptor_factory: Arc<dyn FetchAdaptorFactory>,
}

impl FetchRouteEntry {
    /// Binds one provider-local credential source to a trusted adaptor.
    ///
    /// Credentials remain local policy. The bound manifest
    /// identity is always derived from the same adaptor object that constructs
    /// the request and interprets the response.
    pub fn new(
        provider: Arc<dyn FetchProvider>,
        adaptor_factory: Arc<dyn FetchAdaptorFactory>,
    ) -> Result<Self, FetchRouteBindingError> {
        let execution_environment = adaptor_factory.execution_environment();
        let provider_environment = provider.execution_environment();
        if provider_environment != execution_environment {
            return Err(FetchRouteBindingError {
                provider: provider_environment,
                adaptor: execution_environment,
            });
        }
        Ok(Self {
            execution_environment,
            provider,
            adaptor_factory,
        })
    }

    /// Returns the trusted execution-environment commitment selected for this
    /// route.
    #[must_use]
    pub const fn execution_environment(&self) -> ContentId {
        self.execution_environment
    }
}

impl std::fmt::Debug for FetchRouteRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set()
            .entries(
                self.routes
                    .keys()
                    .map(|(route, env)| format!("{}/{}@{env}", route.service, route.method)),
            )
            .finish()
    }
}

impl FetchRouteRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        route: FetchRoute,
        entry: FetchRouteEntry,
    ) -> Result<(), DuplicateFetchRoute> {
        let env = entry.execution_environment();
        match self.routes.entry((route, env)) {
            Entry::Occupied(occupied) => Err(DuplicateFetchRoute {
                service: occupied.key().0.service.clone(),
                method: occupied.key().0.method.clone(),
            }),
            Entry::Vacant(vacant) => {
                vacant.insert(entry);
                Ok(())
            }
        }
    }

    /// Look up the entry for `route` whose execution environment matches
    /// `execution_environment` exactly.
    pub fn entry_for(
        &self,
        route: &FetchRoute,
        execution_environment: ContentId,
    ) -> Option<&FetchRouteEntry> {
        self.routes.get(&(route.clone(), execution_environment))
    }

    /// Whether any execution environment is registered for `route`.
    pub fn has_route(&self, route: &FetchRoute) -> bool {
        self.routes.keys().any(|(candidate, _)| candidate == route)
    }

    /// Returns the sole entry registered for `route`, or `None` if the route
    /// is absent or serves multiple execution environments (in which case
    /// callers must select by exact manifest via [`Self::entry_for`]).
    pub fn entry(&self, route: &FetchRoute) -> Option<&FetchRouteEntry> {
        let mut matches = self
            .routes
            .iter()
            .filter_map(|((candidate, _), entry)| (candidate == route).then_some(entry));
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("fetch route {service}/{method} is registered twice")]
pub struct DuplicateFetchRoute {
    pub service: String,
    pub method: String,
}

#[derive(Debug, thiserror::Error)]
#[error("fetch provider environment {provider} does not match adaptor environment {adaptor}")]
pub struct FetchRouteBindingError {
    provider: ContentId,
    adaptor: ContentId,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FetchAdaptorError, FetchAdaptorSession, FetchCall, MockFetchProvider};

    struct FixedAdaptor(ContentId);

    impl crate::FetchAdaptorFactory for FixedAdaptor {
        fn execution_environment(&self) -> ContentId {
            self.0
        }

        fn create(&self, _request: &FetchCall) -> Result<FetchAdaptorSession, FetchAdaptorError> {
            unreachable!("route binding does not prepare a request")
        }
    }

    #[test]
    fn route_refuses_a_provider_for_another_trusted_environment() {
        let provider_environment = ContentId::from_bytes([1; 32]);
        let adaptor_environment = ContentId::from_bytes([2; 32]);
        let provider = Arc::new(MockFetchProvider::new(provider_environment));

        let result = FetchRouteEntry::new(provider, Arc::new(FixedAdaptor(adaptor_environment)));

        assert!(matches!(result, Err(FetchRouteBindingError { .. })));
        let (v3, v4) = (provider_environment, adaptor_environment);
        let r = FetchRoute::new("openai", "fetch");
        let mk = |e| {
            let p = Arc::new(MockFetchProvider::new(e));
            FetchRouteEntry::new(p, Arc::new(FixedAdaptor(e))).unwrap()
        };
        let mut reg = FetchRouteRegistry::new();
        reg.register(r.clone(), mk(v4)).unwrap();
        reg.register(r.clone(), mk(v3)).unwrap();
        assert!(reg.register(r.clone(), mk(v4)).is_err() && reg.has_route(&r));
        assert!(
            reg.entry(&r).is_none() && reg.entry_for(&r, ContentId::from_bytes([9; 32])).is_none()
        );
        assert_eq!(reg.entry_for(&r, v4).unwrap().execution_environment(), v4);
        assert_eq!(reg.entry_for(&r, v3).unwrap().execution_environment(), v3);
    }
}

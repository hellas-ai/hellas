//! Document edits shared by the command line and embedding applications.
use super::*;
use hellas_fetch::HttpTls;
use hellas_gateway::{HttpRoute, HttpTarget, Presentation, Route};

impl Document {
    pub fn add_upstream(
        &mut self,
        name: &str,
        url: &str,
        source: hellas_providers::HttpSecretConfig,
    ) -> Result<(), crate::daemon::Error> {
        if self.backends.contains_key(name) {
            return Err("backend already exists".into());
        }
        let upstream = Upstream::openai_http(url, source)?;
        self.backends.insert(
            name.into(),
            Backend {
                max_in_flight: NonZeroUsize::new(8).unwrap(),
                kind: BackendKind::Fetch {
                    service: name.into(),
                    method: "request".into(),
                    upstream,
                },
            },
        );
        Ok(())
    }

    pub fn add_upstream_model(
        &mut self,
        model: &str,
        id: &str,
    ) -> Result<(), crate::daemon::Error> {
        let BackendKind::Fetch {
            service,
            method,
            upstream: Upstream::Http { credentials, .. },
        } = &self.backends.get(id).ok_or("unknown upstream")?.kind
        else {
            return Err("backend is not an HTTP upstream".into());
        };
        let [api] = credentials.as_slice() else {
            return Err("model API needs one credential scope".into());
        };
        if api.allowed_paths.iter().any(|path| !path.contains("/v1/")) {
            return Err("model API needs a /v1/ path".into());
        }
        let [origin] = api.allowed_origins.as_slice() else {
            return Err("model API needs one origin".into());
        };
        let routes = api
            .allowed_paths
            .iter()
            .map(|upstream_path| Route {
                backends: vec![id.into()],
                presentation: Presentation::Http {
                    targets: [(
                        id.into(),
                        HttpTarget {
                            service: service.clone(),
                            method: method.clone(),
                            route: HttpRoute {
                                path: crate::gateway_work::http_route_path(upstream_path).into(),
                                method: "POST".into(),
                                url: format!("{origin}{upstream_path}"),
                                tls: Some(HttpTls {
                                    roots: api.trust_roots.clone(),
                                    spki_sha256: vec![],
                                }),
                                headers: vec![],
                                max_response_bytes: hellas_fetch::http::MAX_HTTP_RESPONSE_BYTES,
                                models: Some(vec![model.into()]),
                            },
                            seller: None,
                        },
                    )]
                    .into(),
                },
            })
            .collect::<Vec<_>>();
        for route in routes {
            self.add_route(route)?;
        }
        Ok(())
    }

    /// Repeated model selections form one row, preserving candidate order.
    pub fn add_route(&mut self, route: Route) -> Result<(), crate::daemon::Error> {
        let Some(existing) = self
            .routes
            .iter_mut()
            .find(|existing| existing.keys() == route.keys())
        else {
            self.routes.push(route);
            return Ok(());
        };
        if route
            .backends
            .iter()
            .any(|id| existing.backends.contains(id))
        {
            return Err("route already includes this backend".into());
        }
        match (&mut existing.presentation, &route.presentation) {
            (Presentation::Http { targets }, Presentation::Http { targets: added }) => {
                targets.extend(added.clone())
            }
            (old, new) if old == new => {}
            _ => return Err("route presentations disagree".into()),
        }
        existing.backends.extend(route.backends);
        Ok(())
    }

    pub fn remove_backend(&mut self, id: &str) -> Result<(), crate::daemon::Error> {
        if self.backends.remove(id).is_none() {
            return Err("unknown backend".into());
        }
        self.resources.retain(|resource| resource.backend != id);
        for listener in self.listeners.values_mut() {
            if let Listener::Iroh { backends, .. } = listener {
                backends.retain(|backend| backend != id);
            }
        }
        for route in &mut self.routes {
            route.backends.retain(|backend| backend != id);
            if let Presentation::Http { targets } = &mut route.presentation {
                targets.remove(id);
            }
        }
        self.routes.retain(|route| !route.backends.is_empty());
        Ok(())
    }
}

impl Upstream {
    fn openai_http(
        url: &str,
        source: hellas_providers::HttpSecretConfig,
    ) -> Result<Self, crate::daemon::Error> {
        let parsed = url::Url::parse(url)?;
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(
                "upstream must be an HTTPS API URL without credentials, query or fragment".into(),
            );
        }
        let base = parsed.path().trim_end_matches('/');
        let base = base.strip_suffix("/v1").unwrap_or(base);
        Ok(Self::Http {
            plain_http_hosts: vec![],
            allowed_hosts: vec![parsed.host_str().ok_or("upstream has no host")?.into()],
            allow_private_addresses: false,
            credentials: vec![Credential {
                trust_roots: hellas_fetch::HttpTrustRoots::WebPki,
                allowed_origins: vec![parsed.origin().ascii_serialization()],
                allowed_paths: ["responses", "chat/completions", "completions"]
                    .map(|path| format!("{base}/v1/{path}"))
                    .into(),
                allowed_methods: vec!["POST".into()],
                header_name: "authorization".into(),
                source,
            }],
        })
    }
}

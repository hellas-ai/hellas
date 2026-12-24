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

    /// Publish a model on the upstream’s model-bearing operations.
    pub fn add_upstream_model(
        &mut self,
        model: &str,
        id: &str,
    ) -> Result<(), crate::daemon::Error> {
        let BackendKind::Fetch {
            service,
            method,
            upstream:
                Upstream::Http {
                    resource: Some(resource),
                    ..
                },
        } = &mut self.backends.get_mut(id).ok_or("unknown upstream")?.kind
        else {
            return Err("backend is not a credentialed HTTP upstream".into());
        };
        let model_bearing = |operation: &hellas_fetch::resource::Operation| {
            operation.max_request_body_bytes > 0
                && (operation.models.is_some()
                    || operation.metered()
                    || !operation.formats.is_empty())
        };
        if !resource.operations.iter().any(model_bearing) {
            return Err("upstream has no model-bearing operation".into());
        }
        for operation in resource
            .operations
            .iter_mut()
            .filter(|op| model_bearing(op))
        {
            match &mut operation.models {
                Some(hellas_fetch::resource::ModelPolicy::Only(models)) => {
                    if !models.iter().any(|known| known == model) {
                        models.push(model.into());
                    }
                }
                _ => operation.models = Some(vec![model.into()].into()),
            }
        }
        let routes = resource
            .operations
            .iter()
            .filter(|op| model_bearing(op))
            .map(|operation| Route {
                backends: vec![id.into()],
                presentation: Presentation::Http {
                    targets: [(
                        id.into(),
                        HttpTarget {
                            service: service.clone(),
                            method: method.clone(),
                            route: HttpRoute {
                                path: crate::gateway_work::http_route_path(&operation.path).into(),
                                method: operation.method.clone(),
                                url: format!("{}{}", resource.origin, operation.path),
                                tls: resource.tls.clone(),
                                headers: vec![],
                                max_response_bytes: operation.max_response_bytes,
                                models: Some(vec![model.into()]),
                                operation: Some(operation.clone()),
                            },
                            formats: vec![],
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
    pub(super) fn openai_http(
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
        let origin = parsed.origin().ascii_serialization();
        let operations = ["responses", "chat/completions", "completions"]
            .map(|path| {
                let mut operation = hellas_fetch::resource::Operation::plain(
                    "POST",
                    &format!("{base}/v1/{path}"),
                    hellas_fetch::http::MAX_HTTP_REQUEST_BODY_BYTES as u32,
                    &["content-type", "accept"],
                );
                operation.models = Some(hellas_fetch::resource::ModelPolicy::Any);
                operation.replace = vec!["authorization".into()];
                operation
            })
            .into();
        Ok(Self::Http {
            silence_timeout_seconds: None,
            plain_http_hosts: vec![],
            allowed_hosts: vec![parsed.host_str().ok_or("upstream has no host")?.into()],
            allow_private_addresses: false,
            credentials: vec![Credential {
                trust_roots: hellas_fetch::HttpTrustRoots::WebPki,
                origin: origin.clone(),
                header_name: "authorization".into(),
                source,
            }],
            resource: Some(hellas_fetch::HttpResource {
                origin,
                tls: Some(HttpTls {
                    roots: hellas_fetch::HttpTrustRoots::WebPki,
                    spki_sha256: vec![],
                }),
                operations,
            }),
        })
    }
}

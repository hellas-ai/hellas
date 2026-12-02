//! Add a shared Fetch resource to a daemon document.
use anyhow::{Context, Result, ensure};
use hellas_sdk::daemon_config::{
    Backend, BackendKind, Document, Listener, Resource, ResourceKind, Upstream,
};
use std::num::NonZeroUsize;

pub struct ResponsesUpstream {
    pub service: String,
    pub method: String,
    pub upstream: Upstream,
    pub max_in_flight: NonZeroUsize,
}

impl ResponsesUpstream {
    /// Attach the resource to the provider's Work listener. Keep the caller's
    /// existing listeners, budgets and unrelated resources.
    pub fn configure(self, document: &mut Document, resource: Resource) -> Result<()> {
        ensure!(
            matches!(resource.kind, ResourceKind::Responses { .. }),
            "expected a Responses resource"
        );
        ensure!(
            !matches!(self.upstream, Upstream::Http { .. }),
            "expected a Responses upstream"
        );
        if let Some(existing) = document.backends.get(&resource.backend) {
            ensure!(
                matches!(&existing.kind, BackendKind::Fetch { service, method, .. } if service == &self.service && method == &self.method),
                "resource backend belongs to another route"
            );
        }
        if let Upstream::OpenaiResponses { secret: Some(key) } = &self.upstream {
            hellas_providers::OpenAiResponsesFetchProvider::with_bearer(key.clone())?;
        }
        let mut candidate = document.clone();
        let id = resource.backend.clone();
        let listener = if let Some((_, work)) = candidate
            .listeners
            .iter_mut()
            .find(|(_, listener)| matches!(listener, Listener::Iroh { .. }))
        {
            work
        } else {
            ensure!(
                !candidate.listeners.contains_key("work"),
                "work listener name is in use"
            );
            candidate
                .listeners
                .entry("work".into())
                .or_insert_with(|| Listener::Iroh {
                    chain: None,
                    port: 0,
                    backends: Vec::new(),
                })
        };
        if let Listener::Iroh { backends, .. } = listener
            && !backends.contains(&id)
        {
            backends.push(id.clone());
        }
        let backend = Backend {
            max_in_flight: self.max_in_flight,
            kind: BackendKind::Fetch {
                service: self.service,
                method: self.method,
                upstream: self.upstream,
            },
        };
        resource
            .fetch_policy(&backend)
            .map_err(anyhow::Error::from_boxed)?;
        candidate.backends.insert(id, backend);
        if let Some(old) = candidate
            .resources
            .iter_mut()
            .find(|old| old.name == resource.name)
        {
            ensure!(
                old.resource == resource.resource
                    && old.account == resource.account
                    && old.backend == resource.backend,
                "resource ID, upstream account and backend are fixed for an existing share"
            );
            *old = resource;
        } else {
            candidate.resources.push(resource);
        }
        candidate
            .validate()
            .map_err(anyhow::Error::msg)
            .context("invalid shared resource")?;
        *document = candidate;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

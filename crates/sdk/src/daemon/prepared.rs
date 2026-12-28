//! A validated candidate owns sockets and models; storage opens only at activation.
use super::*;
use hellas_gateway::BackendInfo;

pub(super) struct Prepared {
    pub revision: Revision,
    pub document: Document,
    pub models: hellas_gateway::router::Models,
    pub index: BTreeMap<String, runtime::ModelIndex>,
    pub entries: BTreeMap<String, BackendEntry>,
    pub reuse: BTreeSet<String>,
    pub info: Vec<BackendInfo>,
    pub routers: BTreeMap<String, Router>,
    pub listeners: BTreeMap<String, Arc<BoundListener>>,
}

impl Prepared {
    pub fn configuration(
        &self,
        core: &Core,
    ) -> Result<hellas_authority::model::grant::configuration::NodeConfiguration> {
        for (id, listener) in &self.listeners {
            if let Some(error) = listener.failure.get() {
                return Err(format!("listener {id}: {error}").into());
            }
        }
        let old = core.snapshot.load_full();
        for (id, entry) in &self.entries {
            if let Err(error) = &entry.target
                && !(old.document.backends.get(id) == self.document.backends.get(id)
                    && old
                        .work
                        .backend(id)
                        .is_some_and(|backend| backend.error().is_some()))
            {
                return Err(format!("backend {id}: {error}").into());
            }
        }
        let configuration = self.document.configuration(&self.info, &self.models)?;
        let allowed: BTreeSet<_> = self
            .document
            .listeners
            .values()
            .find_map(|listener| match listener {
                Listener::Iroh { backends, .. } => Some(backends),
                _ => None,
            })
            .map_or_else(
                || self.document.backends.keys().collect(),
                |backends| backends.iter().collect(),
            );
        let mut executable: Vec<_> = self
            .entries
            .iter()
            .filter(|(id, _)| allowed.contains(id))
            .filter_map(|(_, entry)| {
                Some((entry.target.as_ref().ok()?, entry.evaluator.as_deref()))
            })
            .collect();
        for info in &self.info {
            if self.reuse.contains(&info.id) && allowed.contains(&info.id) {
                executable.push((
                    old.work.target(&info.id).expect("reused backend"),
                    info.evaluator.as_deref(),
                ));
            }
        }
        crate::gateway_work::provider::validate_resources(&executable, configuration.resources())
            .map_err(Error::from)?;
        Ok(configuration)
    }

    pub async fn activate(self, core: &Core) -> Arc<Snapshot> {
        #[cfg(feature = "compute")]
        let mut prepared = self;
        #[cfg(not(feature = "compute"))]
        let prepared = self;
        #[cfg(feature = "compute")]
        for (id, files) in prepared.index {
            if let Err(error) = core.runtime.index(files).await {
                let error = configuration_error(error, &prepared.document.redacted().1).to_string();
                prepared.entries.insert(
                    id.clone(),
                    BackendEntry::unavailable(&prepared.document.backends[&id], error),
                );
                prepared.reuse.remove(&id);
            }
        }
        #[cfg(not(feature = "compute"))]
        let _ = prepared.index;
        let mut entries = BTreeMap::new();
        for (id, entry) in prepared.entries {
            let entry = match entry.activate(&core.runtime).await {
                Ok(entry) => entry,
                Err(error) => {
                    let error =
                        configuration_error(error, &prepared.document.redacted().1).to_string();
                    BackendEntry::unavailable(&prepared.document.backends[&id], error)
                }
            };
            entries.insert(id, entry);
        }
        for listener in prepared.listeners.values() {
            if !listener.started.load(std::sync::atomic::Ordering::Acquire)
                && let Bound::Iroh(bound) = &listener.bound
                && let Err(error) = bound.activate(core).await
            {
                let error = configuration_error(error, &prepared.document.redacted().1).to_string();
                let _ = listener.failure.set(error);
                bound.endpoint.close().await;
            }
        }
        let old = core.snapshot.load_full();
        let work = ExecutorGateway::prepare(
            entries,
            core.runtime.options.signer.clone(),
            core.jobs.clone(),
            Some(&old.work),
            &prepared.reuse,
            &prepared.info,
            Some(core.runtime.grant_channels()),
        );
        Arc::new(Snapshot {
            revision: prepared.revision,
            document: prepared.document,
            work,
            routers: prepared.routers,
            listeners: prepared.listeners,
        })
    }
}

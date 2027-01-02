//! Provider-side exact lookup. An admitted permit owns its selected snapshot entry.
use super::{Backend, BackendState, ExecutorGateway};
use crate::daemon::Core;
use hellas_auth::PublicKey;
use hellas_channel::work::{
    Admitted, BackendFault, PaidProgress, WorkBackend,
    admission::{AdmissionError, BackendKey, ReservedExecution, WorkPermit},
};
use hellas_gateway::jobs::{Job, Origin, Outcome, Request};
use hellas_rpc::{OutputEventEnvelope, protocol::invocation::output::was_cancelled};
use std::sync::{Arc, Weak};

#[derive(Clone)]
pub(crate) struct IrohBackend {
    pub core: Weak<Core>,
    pub assurance: hellas_rpc::Assurance,
}
impl Backend {
    fn executor_handle(&self) -> Result<&hellas_executor::ExecutorHandle, BackendFault> {
        match &self.state {
            BackendState::Unavailable(error) => Err(BackendFault::caused_by(
                std::io::Error::other(error.clone()),
            )),
            BackendState::Local { execution, .. } => Ok(&execution.backend),
            BackendState::Fetch { execution, .. } => Ok(execution),
            BackendState::Grant(_) | BackendState::Paid(_) => Err(BackendFault::caused_by(
                std::io::Error::other("iroh cannot forward work"),
            )),
        }
    }
}
pub(crate) fn validate_resources(
    backends: &[(&Backend, Option<&str>)],
    resources: &[hellas_authority::model::grant::records::GrantPolicy],
) -> Result<(), &'static str> {
    use hellas_rpc::protocol::invocation::{Admission, fetch::FetchRoutePolicy};
    for resource in resources {
        let mut compute = None;
        for admission in &resource.invocation_policy.admissions {
            let available = backends.iter().any(|(inner, _evaluator_name)| match (admission, &inner.state) {
                    #[cfg(feature = "compute")]
                    (Admission::Compute(rule), BackendState::Local { .. }) => _evaluator_name.is_some_and(|e| resource.backend_evaluator.as_deref().is_none_or(|advertised| advertised == e) &&
                        rule.evaluator.as_deref().is_none_or(|wanted| wanted == e)),
                    (Admission::Fetch { admission }, BackendState::Fetch { policy, .. }) =>
                        matches!(admission.route, FetchRoutePolicy::SealedRoute { .. }) && policy.admissions.iter().any(|offered| {
                            matches!(offered, Admission::Fetch { admission: offered } if offered.route == admission.route && offered.contract == admission.contract)
                        }),
                    _ => false,
                });
            if matches!(admission, Admission::Compute(_)) {
                *compute.get_or_insert(false) |= available;
            } else if !available {
                return Err("resource has no backend with its evaluator or Fetch contract");
            }
        }
        if compute == Some(false) {
            return Err("resource has no backend with its evaluator or Fetch contract");
        }
    }
    Ok(())
}
impl ExecutorGateway {
    fn lookup(&self, allowed: &[String], key: &BackendKey) -> Result<Arc<Backend>, BackendFault> {
        self.backends.iter().find_map(|(id, inner)| {
            if !allowed.contains(id) { return None; }
            let matches = match key {
                BackendKey::Compute(evaluator) => inner.evaluator.as_ref() == Some(evaluator),
                BackendKey::Fetch { service, method } => inner.fetch_routes().iter().any(|route| {
                    matches!(route, hellas_rpc::protocol::invocation::fetch::FetchRoutePolicy::SealedRoute { service: offered_service, method: offered_method } if service == offered_service && method == offered_method)
                }),
            };
            matches.then(|| inner.clone())
        }).ok_or_else(|| AdmissionError::Unsupported(key.domain()).into())
    }
}
impl IrohBackend {
    fn admit(
        &self,
        key: &BackendKey,
        caller: PublicKey,
        recovered: bool,
    ) -> Result<(Arc<Job>, Arc<Backend>), BackendFault> {
        let core = self.core.upgrade().ok_or(AdmissionError::Closed)?;
        let snapshot = core.snapshot.load_full();
        let Some((id, backends)) = snapshot
            .document
            .listeners
            .iter()
            .find_map(|(id, listener)| match listener {
                crate::daemon_config::Listener::Iroh { backends, .. } => Some((id, backends)),
                _ => None,
            })
        else {
            return Err(AdmissionError::Closed.into());
        };
        let request = Request {
            origin: Origin::Iroh {
                peer: hex::encode(caller.bytes()),
            },
            method: "work.execute".into(),
            path: id.clone(),
        };
        let job = if recovered {
            core.jobs.recover(&request)
        } else {
            core.jobs.admit(&request)
        }
        .map_err(BackendFault::caused_by)?;
        let inner = snapshot.work.lookup(backends, key)?;
        Ok((job, inner))
    }
}
impl WorkBackend for IrohBackend {
    fn try_admit(&self, key: &BackendKey, caller: PublicKey) -> Result<WorkPermit, BackendFault> {
        let (job, inner) = self.admit(key, caller, false)?;
        let slot = inner
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| AdmissionError::Capacity)?;
        let permit = inner
            .executor_handle()?
            .try_admit(key, caller)?
            .with_permit(slot)
            .cancellable(job.cancellation());
        Ok(permit.retaining(reserved(inner, job)))
    }

    async fn execute(&self, input: Admitted) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
        self.execute_stream(input, Arc::new(|_| Ok(()))).await
    }

    async fn execute_stream(
        &self,
        input: Admitted,
        progress: PaidProgress,
    ) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
        if input.invocation().request.assurance > self.assurance {
            return Err(BackendFault::caused_by(std::io::Error::other(
                "invocation requires stronger assurance than this listener provides",
            )));
        }
        let input = if input.admission().backend().is_some() {
            input
        } else {
            let key = BackendKey::of(input.invocation())?;
            let caller = input.admission().caller().ok_or(AdmissionError::Closed)?;
            let (job, inner) = self.admit(&key, caller, true)?;
            let permit = tokio::select! {
                () = input.admission().cancelled() => return Err(AdmissionError::Cancelled.into()),
                () = job.cancelled() => return Err(AdmissionError::Cancelled.into()),
                permit = async {
                    let slot = inner.slots.clone().acquire_owned().await
                        .map_err(|_| AdmissionError::Closed)?;
                    inner.executor_handle()?.reserve(&key).await.map(|permit| permit.with_permit(slot))
                } => permit?,
            };
            let permit = permit
                .cancellable(job.cancellation())
                .retaining(reserved(inner, job));
            input.with_permit(permit)
        };
        let selected = input.admission().backend().ok_or(AdmissionError::Closed)?;
        (selected.execute)(input, progress).await
    }
}
fn reserved(inner: Arc<Backend>, job: Arc<Job>) -> Arc<ReservedExecution> {
    let selected = Arc::new((inner, job));
    Arc::new(ReservedExecution {
        execute: Box::new(move |input, progress| {
            let selected = selected.clone();
            Box::pin(async move {
                let (inner, job) = &*selected;
                let owed = input.admission().is_owed();
                job.running(&inner.id);
                job.accepted();
                let result = inner
                    .executor_handle()?
                    .execute_stream(input, progress)
                    .await;
                job.finish(
                    if result.as_ref().is_ok_and(|events| {
                        events.last().is_some_and(|event| {
                            event.event().body().kind()
                                == hellas_rpc::protocol::invocation::output::TERMINAL
                        })
                    }) {
                        Outcome::Completed
                    } else {
                        Outcome::Failed
                    },
                );
                // The buyer pays for its own cancellation only, also when both
                // stopped the job.
                if owed
                    && job.is_cancelled()
                    && result.as_ref().is_ok_and(|events| was_cancelled(events))
                {
                    return Err(AdmissionError::Cancelled.into());
                }
                result
            })
        }),
    })
}

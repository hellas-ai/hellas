//! HTTP route declarations and execution on the selected backend.
use crate::{WorkFetchRequest, WorkGatewayError, WorkOutputStream};
use hellas_client::model::{ModelKind, ModelPackage, ModelRequest, ModelSpec};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Route {
    pub backends: Vec<String>,
    #[serde(flatten)]
    pub presentation: Presentation,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Presentation {
    Model {
        model: String,
        package: ModelSpec,
        modality: ModelKind,
        #[serde(default = "default_tokens")]
        max_tokens: u32,
    },
    Http {
        targets: BTreeMap<String, HttpTarget>,
    },
    Speech {
        model: String,
        target: crate::speech::SpeechTarget,
    },
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpTarget {
    pub service: String,
    pub method: String,
    pub route: crate::HttpRoute,
    /// The wire formats the gateway may encode a text request in, each with
    /// the route of the operation that accepts it. With any, the target
    /// serves every text protocol rather than its route's path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formats: Vec<Format>,
}

/// One wire format a seller's operation accepts, and that operation's route.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Format {
    pub seller: hellas_adaptors::seller::Seller,
    pub route: crate::HttpRoute,
}

impl HttpTarget {
    /// The Work Fetch job that sends `upstream` to this target.
    pub(crate) fn work(
        &self,
        upstream: &hellas_fetch::http::HttpFetchRequest,
    ) -> Result<WorkFetchRequest, WorkGatewayError> {
        upstream
            .validate()
            .map_err(|e| WorkGatewayError::Rejected(e.into()))?;
        Ok(WorkFetchRequest {
            service: self.service.clone(),
            method: self.method.clone(),
            body: serde_json::to_vec(upstream).map_err(|e| WorkGatewayError::Rejected(e.into()))?,
        })
    }
}

fn default_tokens() -> u32 {
    128
}

impl Route {
    /// Packages needed by model presentations, including native speech.
    pub fn model_package(&self) -> Option<(&str, &ModelSpec)> {
        match &self.presentation {
            Presentation::Model { model, package, .. }
            | Presentation::Speech {
                model,
                target: crate::speech::SpeechTarget::Native { package, .. },
            } => Some((model, package)),
            _ => None,
        }
    }

    pub fn keys(&self) -> Vec<(String, String, Option<String>)> {
        let (paths, method, models) = match &self.presentation {
            Presentation::Model {
                model, modality, ..
            } => (
                match modality {
                    ModelKind::Text => crate::state::PATHS.to_vec(),
                    ModelKind::Decision => vec![crate::decision::PATH],
                    ModelKind::Transcription => vec![crate::audio::PATH],
                    ModelKind::Speech => vec![crate::speech::PATH],
                    ModelKind::Image => vec![crate::image::PATH],
                },
                "POST",
                vec![model.clone()],
            ),
            Presentation::Speech { model, .. } => {
                (vec![crate::speech::PATH], "POST", vec![model.clone()])
            }
            Presentation::Http { targets } => {
                let Some(target) = targets.values().next() else {
                    return vec![];
                };
                let route = &target.route;
                let (paths, method) = if target.formats.is_empty() {
                    (vec![route.path.as_str()], route.method.as_str())
                } else {
                    (crate::state::PATHS.to_vec(), "POST")
                };
                (paths, method, route.models.clone().unwrap_or_default())
            }
        };
        paths
            .into_iter()
            .flat_map(|path| {
                if models.is_empty() {
                    vec![(path.into(), method.into(), None)]
                } else {
                    models
                        .iter()
                        .map(|model| (path.into(), method.into(), Some(model.clone())))
                        .collect()
                }
            })
            .collect()
    }
}

pub(crate) struct RouteExecution {
    pub packages: BTreeMap<String, Arc<ModelPackage>>,
}

impl RouteExecution {
    pub fn require_kind(&self, kind: ModelKind) -> crate::GatewayResult<()> {
        if self.packages.is_empty() || self.packages.values().any(|package| package.kind() != kind)
        {
            return Err(crate::GatewayError::Presentation(
                "model package does not match presentation".into(),
            ));
        }
        Ok(())
    }

    pub async fn compute<'r>(
        &self,
        selection: &mut crate::routing::Selection,
        needs_step_bound: bool,
        request: impl Fn(Option<u64>) -> ModelRequest<'r>,
    ) -> Result<(Arc<ModelPackage>, WorkOutputStream<crate::ComputeEvent>), WorkGatewayError> {
        let request = &request;
        let work = selection.work.clone();
        execute(selection, |id, job| {
            let work = work.clone();
            async move {
                let backends = work.backends();
                let evaluator = crate::BackendInfo::evaluator_for(&backends, &id)
                    .ok_or(WorkGatewayError::Unsupported)?;
                let package = self
                    .packages
                    .get(evaluator)
                    .ok_or(WorkGatewayError::Unsupported)?;
                let steps = if needs_step_bound {
                    work.max_steps(&id, &job).await?
                } else {
                    None
                };
                let prepared = package
                    .render_job(&request(steps))
                    .await
                    .map_err(|error| WorkGatewayError::Rejected(error.into()))?;
                Ok((package.clone(), work.run(&id, job, prepared)?))
            }
        })
        .await
    }

    pub async fn fetch(
        &self,
        selection: &mut crate::routing::Selection,
        mut request: impl FnMut(&str) -> Result<WorkFetchRequest, WorkGatewayError>,
    ) -> Result<crate::WorkFetchStream, WorkGatewayError> {
        let work = selection.work.clone();
        execute(selection, |id, job| {
            let prepared = request(&id);
            let work = work.clone();
            async move { Ok(((), work.fetch(&id, job, prepared?)?)) }
        })
        .await
        .map(|(_, stream)| stream)
    }
}

// No presentation sees output until the shared failover boundary is resolved.
async fn execute<T, E: Send + 'static, F>(
    selection: &mut crate::routing::Selection,
    mut attempt: impl FnMut(String, Arc<crate::jobs::Job>) -> F,
) -> Result<(T, WorkOutputStream<E>), WorkGatewayError>
where
    F: std::future::Future<Output = Result<(T, WorkOutputStream<E>), WorkGatewayError>>,
{
    use futures::StreamExt;
    let mut last = WorkGatewayError::Busy(crate::WorkGatewayBusy);
    let mut payment_required = None;
    while let Some(id) = selection.next() {
        if selection.job.is_cancelled() {
            selection.job.stopped();
            return Err(WorkGatewayError::Busy(crate::WorkGatewayBusy));
        }
        let job = selection.job.clone();
        let attempted = tokio::select! {
            biased;
            () = job.cancelled() => {
                job.stopped();
                return Err(WorkGatewayError::Busy(crate::WorkGatewayBusy));
            }
            attempted = attempt(id.clone(), selection.job.clone()) => attempted,
        };
        let started = match attempted {
            Ok((target, mut stream)) => {
                let first = loop {
                    if job.is_cancelled()
                        && !job.proposal().load(std::sync::atomic::Ordering::Acquire)
                    {
                        job.stopped();
                        return Err(WorkGatewayError::Busy(crate::WorkGatewayBusy));
                    }
                    let proposed = job.proposal().load(std::sync::atomic::Ordering::Acquire);
                    tokio::select! {
                        biased;
                        () = job.cancelled(), if !proposed => {
                            if !job.proposal().load(std::sync::atomic::Ordering::Acquire) {
                                job.stopped();
                                return Err(WorkGatewayError::Busy(crate::WorkGatewayBusy));
                            }
                        }
                        item = stream.next() => break item,
                    }
                };
                match first {
                    Some(Ok(first)) => Ok((
                        target,
                        Box::pin(futures::stream::iter([Ok(first)]).chain(stream))
                            as WorkOutputStream<E>,
                    )),
                    Some(Err(error)) => Err(error),
                    None => Err(WorkGatewayError::Execution(
                        "execution ended before acceptance".into(),
                    )),
                }
            }
            Err(error) => Err(error),
        };
        match started {
            Ok(stream) => {
                selection.accept(&id);
                return Ok(stream);
            }
            Err(WorkGatewayError::PreProposal(error)) => {
                if selection.job.is_cancelled() {
                    selection.job.stopped();
                    return Err(*error);
                }
                match *error {
                    WorkGatewayError::PaymentRequired(reason) => {
                        payment_required.get_or_insert((id, reason));
                    }
                    error => last = error,
                }
            }
            Err(error) => return Err(error),
        }
    }
    if let Some((backend, reason)) = payment_required {
        selection.backend = Some(backend);
        return Err(reason.into());
    }
    Err(last)
}

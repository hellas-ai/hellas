//! Only the run owner records a result. CancelWork waits for its decision.
use super::*;
use crate::model::work::cancel_request_digest;
use hellas_rpc::pb::work::{
    CancelWorkRequest, CancelWorkResponse, Refusable, WorkCancelled, WorkEnded, WorkRoute,
    cancel_work_response::Outcome,
};

fn ended((result, signature): &(WorkResult, Sig)) -> Outcome {
    match result.outcome {
        WorkResultOutcome::Cancelled => Outcome::Charged(signature.as_bytes().to_vec()),
        _ => Outcome::Ended(WorkEnded {}),
    }
}

impl WorkService {
    pub(super) async fn cancel(
        &self,
        request: CancelWorkRequest,
        context: TransportContext,
    ) -> CancelWorkResponse {
        match self.stop_job(request, context).await {
            Ok(outcome) => CancelWorkResponse {
                outcome: Some(outcome),
            },
            Err(error) => CancelWorkResponse::refused(refused(error)),
        }
    }

    async fn stop_job(
        &self,
        request: CancelWorkRequest,
        context: TransportContext,
    ) -> Result<Outcome, DeliverError> {
        let work = work_id_bytes(&request.work_id).ok_or(DeliverError::Malformed("work id"))?;
        let exporter = context.open_exporter.ok_or(DeliverError::Unbindable)?;
        let mut endpoint = self.endpoint().await?;
        endpoint.authenticate(
            request.route.as_ref(),
            &request.client_signature,
            cancel_request_digest(endpoint.state().channel(), work, &exporter),
        )?;
        loop {
            let changed = self.endpoint.changed().notified();
            let state = endpoint.state();
            if let Some(terminal) = state.terminal_by_id(work) {
                if terminal.proposal.authorization.worker != state.side() {
                    return Err(DeliverError::Unbound);
                }
                return match &terminal.outcome {
                    TerminalOutcome::Certified { signed_result, .. } => Ok(ended(signed_result)),
                    TerminalOutcome::Failed { .. } => Ok(Outcome::Cancelled(WorkCancelled {})),
                    TerminalOutcome::Indeterminate => Ok(Outcome::Refused(WorkRefused {
                        code: WorkRefusalCode::Conflict as i32,
                        reason: terminal.outcome.name().into(),
                        grant: None,
                    })),
                    outcome => Err(DeliverError::Terminated {
                        outcome: outcome.name(),
                    }),
                };
            }
            let job = state.job_by_id(work).ok_or(DeliverError::NoSuchJob)?;
            if job.authorization().worker != state.side() {
                return Err(DeliverError::Unbound);
            }
            match job.result() {
                Some(signed) => return Ok(ended(signed)),
                None if state.job_is_indeterminate(work) => {
                    let _changed = self.endpoint.announce();
                    endpoint.mark_indeterminate(work).await?;
                    continue;
                }
                None if matches!(job.phase(), JobPhase::Running | JobPhase::Streaming) => {
                    self.live.stop(work)
                }
                _ => {
                    let _changed = self.endpoint.announce();
                    endpoint.fail(work).await?;
                    return Ok(Outcome::Cancelled(WorkCancelled {}));
                }
            }
            drop(endpoint);
            changed.await;
            endpoint = self.endpoint().await?;
        }
    }
}

/// What remains for the buyer after asking the provider to stop.
pub enum CancelOutcome {
    /// The job ended unpaid.
    Cancelled,
    /// Collect the existing result as usual.
    Ended,
    /// Pay the verified cancellation.
    Charged,
}

/// Stop one accepted job.
pub async fn cancel_work<T>(
    transport: T,
    client: &mut impl ClientChannel,
    work_id: Digest,
) -> Result<CancelOutcome, DeliverError>
where
    T: StreamTransport + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
    T::Stream: 'static,
{
    let exporter = transport
        .context()
        .open_exporter
        .ok_or(DeliverError::Unbindable)?;
    let request = {
        let held = client.client().await?;
        let channel = held.state().channel();
        let digest = cancel_request_digest(channel, work_id, &exporter);
        CancelWorkRequest {
            route: Some(WorkRoute::payment(channel.id())),
            work_id: work_id.as_bytes().to_vec(),
            client_signature: held.signer.sign(signing_hash(digest)).as_bytes().to_vec(),
        }
    };
    let response = WorkClientImpl::new(transport).cancel_work(request).await?;
    match response.outcome {
        Some(Outcome::Cancelled(_)) => {
            client.client().await?.fail(work_id).await?;
            Ok(CancelOutcome::Cancelled)
        }
        Some(Outcome::Ended(_)) => Ok(CancelOutcome::Ended),
        Some(Outcome::Charged(signed)) => {
            // Only the reply to our own stop may authorize this payment.
            let mut endpoint = client.client().await?;
            let state = endpoint.state();
            let job = state.job_by_id(work_id).ok_or(DeliverError::NoSuchJob)?;
            let result = job.cancelled_result();
            let signature =
                signature(&signed).ok_or(DeliverError::Malformed("provider signature"))?;
            let signed = SignedWorkResult { result, signature };
            if !Secp256k1Verifier::new().verify_sig(
                signature,
                state.channel().signer(job.authorization.worker),
                signing_hash(result_digest(state.channel(), &result)),
            ) {
                return Err(DeliverError::Malformed("provider signature"));
            }
            endpoint
                .save_result(CheckedResult {
                    signed,
                    transcript: bytes::Bytes::new(),
                })
                .await?;
            Ok(CancelOutcome::Charged)
        }
        Some(Outcome::Refused(refused)) if refused.code == WorkRefusalCode::Conflict as i32 => {
            client.client().await?.mark_indeterminate(work_id).await?;
            Ok(CancelOutcome::Cancelled)
        }
        Some(Outcome::Refused(refused)) => Err(DeliverError::Refused {
            refusal: WorkRefusal::from_code(refused.code)
                .ok_or(DeliverError::Malformed("refusal code"))?,
            reason: refused.reason,
        }),
        None => Err(DeliverError::Malformed("cancellation reply")),
    }
}

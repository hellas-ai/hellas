//! The owner's cancellation of accepted work it no longer wants.
use super::*;
use hellas_rpc::pb::work::{
    CancelWorkRequest, CancelWorkResponse, WorkCancelled, WorkEnded, cancel_work_response,
};

/// What a cancellation found.
enum Cancelled {
    /// The job was queued or running; its execution is now cancelled.
    Running,
    /// The job had already ended, or is recording its terminal.
    Ended,
}

impl GrantService {
    /// Cancels the execution of a job on a channel the caller owns, as a
    /// deadline or revocation would: the executor stops, and the job ends
    /// with the terminal [`GrantService::finish`] records, whose usage is
    /// charged as it says. A job already ended, or already recording its
    /// terminal, is left alone. The answer waits until the job has given
    /// back its capacity, so its owner may at once propose another.
    pub(super) async fn cancel(
        &self,
        access: &Access,
        request: &CancelWorkRequest,
    ) -> CancelWorkResponse {
        let mut decision = access.decision("work.cancel");
        let mut result = async {
            let store = self.node.writer().await?;
            let now = self.node.observed_time(&store);
            access.observe(&mut decision, &store, now);
            let held = self
                .inner
                .lock()
                .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?;
            held.status.check()?;
            let id = digest(&request.work_id)?;
            let channel = ChannelId(digest(
                &request
                    .route
                    .as_ref()
                    .ok_or_else(|| refused(GrantRefusalCode::Unauthorized))?
                    .channel_id,
            )?);
            authorize_route(channel, request.route.as_ref())?;
            // The caller must be the channel's client: a work id alone,
            // which travels in logs, is no authority over the job.
            access.authorize_channel(&store, channel, now)?;
            let book = store
                .state()
                .channel(channel)
                .ok_or_else(|| refused(GrantRefusalCode::Unauthorized))?
                .job_book();
            if book.terminal_by_id(id).is_some() {
                return Ok(Cancelled::Ended);
            }
            match held
                .live
                .get(&id)
                .filter(|live| live.authorization.channel_id == channel)
            {
                Some(live) if matches!(live.phase, LivePhase::Queued | LivePhase::Running) => {
                    live.cache.cancel();
                    Ok(Cancelled::Running)
                }
                Some(_) => Ok(Cancelled::Ended),
                None => Err(refused(GrantRefusalCode::OutputUnavailable)),
            }
        }
        .await;
        if result.is_ok()
            && let Err(refusal) = self.stopped(&request.work_id).await
        {
            result = Err(refusal);
        }
        match decision.finish_work(result) {
            Ok(Cancelled::Running) => CancelWorkResponse {
                outcome: Some(cancel_work_response::Outcome::Cancelled(WorkCancelled {})),
            },
            Ok(Cancelled::Ended) => CancelWorkResponse {
                outcome: Some(cancel_work_response::Outcome::Ended(WorkEnded {})),
            },
            Err(refusal) => CancelWorkResponse::refused(refusal),
        }
    }

    /// Resolves once the job neither runs nor holds any capacity.
    async fn stopped(&self, work: &[u8]) -> Result<(), WorkRefused> {
        let id = digest(work)?;
        loop {
            let changed = self.node.store.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let held = self
                    .inner
                    .lock()
                    .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?;
                held.status.check()?;
                if !held.live.get(&id).is_some_and(|live| live.phase.active()) {
                    break;
                }
            }
            changed.await;
        }
        // Ends the job if its own ending could not be saved.
        self.node.writer().await?;
        Ok(())
    }
}

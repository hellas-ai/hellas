//! Shared grant session ownership across direct and gateway callers.
//!
//! Multiple resources on the same grant share one [`GrantChannel`] keyed by
//! [`GrantChannelKey`], overlapping collection while preserving one sequential
//! nonce history. [`GrantTarget::acquire`] returns a [`GrantLease`] that holds
//! the channel's active lease count through proposal, collection, confirmed
//! cancellation or durable reconciliation.
use super::GrantTarget;
use super::invoke::Run;
use crate::execution::{
    AttemptError, Completed, ExecutionError, ExecutionTerms, Stop, before_proposal, check_deadline,
    committed, pre, run_grant_shared, within,
};
use crate::gateway_work::WorkRequest;
use crate::job::JobInput;
use crate::paid_client::{combined_trust, required_assurance};
use hellas_auth::authority::{GrantId, NodeKey};
use hellas_authority::model::grant::ChannelClient;
use hellas_client::grant::{GrantSession, GrantSessionOptions};
use hellas_gateway::WorkShutdownError;
use hellas_kernel::NetworkId;
use hellas_rpc::ContentId;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// Standing resolves every offer generation for this client to one shared channel.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct GrantChannelKey {
    pub journal_root: PathBuf,
    pub network: NetworkId,
    pub provider: ContentId,
    pub grant: GrantId,
    pub client: ChannelClient,
}

impl GrantChannelKey {
    pub(crate) fn from_options(options: &GrantSessionOptions) -> Option<Self> {
        let offer = options.target.offer();
        Some(Self {
            journal_root: options.journal_root.as_path().to_owned(),
            network: offer.network,
            provider: offer.provider.content_id(),
            grant: offer.grant.id,
            client: ChannelClient {
                principal: options.principal,
                node: NodeKey::from_public_key(options.signer.public_key()).ok()?,
            },
        })
    }
}

pub(crate) type GrantChannels = HashMap<GrantChannelKey, Weak<GrantChannel>>;

#[derive(Default)]
pub(crate) struct GrantChannel {
    pub(crate) session: tokio::sync::Mutex<Option<GrantSession>>,
    pub(crate) active: Arc<AtomicUsize>,
    pub(crate) members: Mutex<BTreeSet<String>>,
    pub(crate) retired: AtomicBool,
    pub(crate) down: Arc<AtomicBool>,
    pub(crate) error: Arc<Mutex<Option<String>>>,
    cleanup: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl GrantChannel {
    #[cfg(test)]
    pub(crate) fn active_leases(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Hand off idle scoped shutdown to a tracked task on `runtime` (or the
    /// ambient runtime) before any suspension, rechecking `active == 0` under
    /// the session lock so concurrent acquisitions are never disrupted.
    pub(crate) fn spawn_scoped_cleanup(
        self: &Arc<Self>,
        runtime: Option<&tokio::runtime::Handle>,
    ) -> Option<tokio::sync::oneshot::Receiver<std::result::Result<(), ExecutionError>>> {
        let handle = runtime
            .cloned()
            .or_else(|| tokio::runtime::Handle::try_current().ok())?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let channel = Arc::clone(self);
        let task = handle.spawn(async move {
            let mut guard = channel.session.lock().await;
            let result = if channel.active.load(Ordering::Acquire) == 0
                && let Some(mut session) = guard.take()
            {
                session.shutdown().await.map_err(ExecutionError::from)
            } else {
                Ok(())
            };
            let _ = tx.send(result);
        });
        let mut cleanup = self.cleanup.lock().unwrap();
        cleanup.retain(|handle| !handle.is_finished());
        cleanup.push(task);
        Some(rx)
    }

    pub(crate) async fn drain_cleanup(&self) {
        let tasks = std::mem::take(&mut *self.cleanup.lock().unwrap());
        for task in tasks {
            let _ = task.await;
        }
    }

    pub(crate) async fn close_if_idle(&self) -> std::result::Result<(), WorkShutdownError> {
        if !(self.retired.load(Ordering::Acquire) || self.down.load(Ordering::Acquire))
            || self.active.load(Ordering::Acquire) != 0
        {
            return Ok(());
        }
        let mut session = self.session.lock().await;
        if (self.retired.load(Ordering::Acquire) || self.down.load(Ordering::Acquire))
            && self.active.load(Ordering::Acquire) == 0
            && let Some(mut session) = session.take()
        {
            session
                .shutdown()
                .await
                .map_err(|error| WorkShutdownError::Recovery(Arc::new(error)))?;
        }
        Ok(())
    }
}

/// Active lease on a shared [`GrantChannel`] whose session covers the target's
/// generation and resource.
/// Holding this lease keeps `channel.active > 0` until the invocation finishes
/// (including confirmed grant cancellation on disconnect) and releases cleanly.
pub(crate) struct GrantLease {
    pub(crate) channel: Arc<GrantChannel>,
    runtime: Option<tokio::runtime::Handle>,
    scoped: bool,
    opened: bool,
    released: bool,
}

impl GrantLease {
    fn enter(channel: Arc<GrantChannel>, scoped: bool) -> Self {
        channel.active.fetch_add(1, Ordering::AcqRel);
        Self {
            channel,
            runtime: tokio::runtime::Handle::try_current().ok(),
            scoped,
            opened: false,
            released: false,
        }
    }

    /// Release the lease. The final decrement atomically hands off scoped
    /// shutdown to a tracked task before suspending so cancelling `release`
    /// never strands an open journal.
    pub(crate) async fn release(mut self) -> std::result::Result<(), ExecutionError> {
        self.released = true;
        let previous = self.channel.active.fetch_sub(1, Ordering::AcqRel);
        if self.scoped && previous == 1 {
            if let Some(rx) = self.channel.spawn_scoped_cleanup(self.runtime.as_ref()) {
                return rx.await.unwrap_or(Ok(()));
            }
            let mut guard = self.channel.session.lock().await;
            if self.channel.active.load(Ordering::Acquire) == 0
                && let Some(mut session) = guard.take()
            {
                return session.shutdown().await.map_err(ExecutionError::from);
            }
        }
        Ok(())
    }
}

impl Drop for GrantLease {
    fn drop(&mut self) {
        if !self.released {
            let previous = self.channel.active.fetch_sub(1, Ordering::AcqRel);
            if self.scoped && previous == 1 {
                let _ = self.channel.spawn_scoped_cleanup(self.runtime.as_ref());
            }
        }
    }
}

impl GrantTarget {
    /// This target under the provider trust it and the saved job require
    /// together, checked before replay, acquisition or session reuse. A Compute
    /// job's pins need Apple evidence. A Fetch commits to its own assurance, so
    /// its pins apply only to a Secure Enclave root.
    fn for_job(
        &self,
        job: Option<&crate::job::Job>,
        refused: fn(ExecutionError) -> AttemptError,
    ) -> std::result::Result<Cow<'_, Self>, AttemptError> {
        let trust = self.options.target.trust();
        let (assurance, policy) = combined_trust(trust.required_assurance, trust.policy(), job)
            .map_err(|error| refused(error.into()))?;
        let assurance = match job.map(|job| job.input()) {
            Some(JobInput::Compute { .. }) => required_assurance(assurance, &policy),
            _ => assurance,
        };
        if assurance == trust.required_assurance && policy == *trust.policy() {
            return Ok(Cow::Borrowed(self));
        }
        let mut target = self.clone();
        target.options.target = (self.options.target)
            .with_trust(trust.narrowed(assurance, policy))
            .map_err(|error| refused(hellas_client::grant::GrantClientError::from(error).into()))?;
        Ok(Cow::Owned(target))
    }

    /// Acquire a validated lease on this grant's shared channel for one generation
    /// and resource. Enforces credential replacement exclusion while other leases
    /// are active and opens the session only when needed.
    pub(crate) fn acquire<'a, 'r>(
        &'a self,
        run: &Run<'r>,
    ) -> impl std::future::Future<Output = std::result::Result<GrantLease, AttemptError>>
    + Send
    + use<'a, 'r> {
        self.lease(run.context, run.deadline, run.stop.clone())
    }

    pub(super) async fn lease(
        &self,
        context: &commonware_runtime::tokio::Context,
        deadline: Option<std::time::SystemTime>,
        stop: Stop,
    ) -> std::result::Result<GrantLease, AttemptError> {
        let mut lease = GrantLease::enter(self.channel.clone(), self.scoped);
        let mut guard =
            before_proposal(context, deadline, &stop, None, lease.channel.session.lock()).await?;
        if guard
            .as_ref()
            .is_some_and(|session| !session.reusable_with(&self.options))
        {
            if lease.channel.active.load(Ordering::Acquire) > 1 {
                return Err(pre(ExecutionError::RecoveryRequired));
            }
            if let Some(mut session) = guard.take() {
                session.shutdown().await.map_err(pre)?;
            }
        }
        if guard.is_none() {
            let transport = self
                .resolve_transport()
                .await
                .map_err(|error| pre(ExecutionError::Local(error.to_string())))?;
            let session = before_proposal(
                context,
                deadline,
                &stop,
                None,
                GrantSession::open((*self.options).clone(), transport),
            )
            .await?
            .map_err(pre)?;
            *guard = Some(session);
            lease.opened = true;
        }
        let session = guard
            .as_ref()
            .ok_or_else(|| pre(ExecutionError::Identity))?;
        let target_offer = self.options.target.offer();
        let session_offer = session.offer().offer();
        if session_offer.grant.id != target_offer.grant.id
            || session.store().channel().generation < target_offer.generation
            || !target_offer
                .grant
                .policies
                .iter()
                .any(|policy| policy.resource == self.policy.resource)
        {
            return Err(pre(ExecutionError::Identity));
        }
        drop(guard);
        Ok(lease)
    }

    /// Unified grant execution for both direct commands and gateway requests.
    pub(crate) async fn invoke(
        &self,
        run: Run<'_>,
    ) -> std::result::Result<Completed, AttemptError> {
        // Work this attempt already proposed may not be tried elsewhere.
        let proposed = match &run.attempt {
            Some(attempt) => attempt.lock().await.has_proposal(),
            None => false,
        };
        let this = self.for_job(run.saved_job, if proposed { committed } else { pre })?;
        let terms = ExecutionTerms::Grant {
            resource: this.policy.resource,
        };
        // Check the whole grant binding before reading output or opening a session.
        if let Some(slot) = run.attempt.as_ref() {
            let WorkRequest::Job(input, _) = run.request else {
                return Err(pre(ExecutionError::Identity));
            };
            let mut attempt = slot.lock().await;
            attempt.matches(input, terms).map_err(pre)?;
            let (bound, _) = attempt.check_grant(&this.options).map_err(pre)?;
            let offer = this.options.target.offer();
            let key = hellas_authority::model::grant::records::grant_producer(&offer.provider)
                .map_err(|error| pre(hellas_client::grant::GrantClientError::from(error)))?;
            let key = hellas_auth::PublicKey::Secp256k1(key.to_bytes());
            let replayed = attempt.replay(Some(key)).await.map_err(pre)?;
            attempt.bind_target(bound).await.map_err(pre)?;
            if let Some((completed, _)) = replayed {
                check_deadline(run.context, run.deadline)?;
                return completed.deliver(run.deliver);
            }
        }

        let lease = this.acquire(&run).await?;
        if lease.opened
            && let Some(on_healthy) = run.on_healthy
        {
            on_healthy(0);
        }

        let Run {
            context,
            request,
            deadline,
            stop,
            proposed,
            observers,
            deliver,
            attempt,
            on_healthy,
            ..
        } = run;
        let mut attempt = attempt.map(|slot| slot.into_inner());

        let mut outcome = run_grant_shared(
            &lease.channel.session,
            request,
            this.policy.resource,
            (context, deadline, &stop, observers, &proposed),
            attempt.as_deref_mut(),
        )
        .await;

        if let Err(AttemptError::Committed(error)) = &outcome
            && matches!(**error, ExecutionError::RecoveryRequired)
            && let Some(tracked) = attempt.as_deref_mut()
        {
            let recovered = async {
                let mut guard = within(context, deadline, lease.channel.session.lock()).await?;
                let session = guard
                    .as_mut()
                    .ok_or_else(|| committed(ExecutionError::Identity))?;
                let facts = within(context, deadline, tracked.recover_grant(session))
                    .await?
                    .map_err(committed)?;
                Err(committed(ExecutionError::Unresolved(Box::new(facts))))
            }
            .await;
            outcome = recovered;
        }

        let delivered = match outcome {
            Ok(completed) => {
                if let Some(on_healthy) = on_healthy {
                    on_healthy(0);
                }
                check_deadline(context, deadline)
                    .map_err(AttemptError::Stopped)
                    .and_then(|()| completed.deliver(deliver))
            }
            Err(error) => Err(error.after_binding(attempt.is_some())),
        };

        let closed = lease.release().await;
        let completed = delivered?;
        closed.map_err(committed)?;
        Ok(completed)
    }
}

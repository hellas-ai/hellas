//! One crate-private invocation path across local, grant and paid targets.
//!
//! `Target::invoke` owns the mode switch for local Compute, locally hosted Fetch,
//! shared Grant and shared Paid work.
use super::paid::DisplayedQuote;
use super::{LocalKind, LocalTarget, Node, Target};
use crate::execution::{
    AttemptError, Completed, Delivery, ExecutionAttempt, ExecutionError, ExecutionObservers,
    RequestStopped, Stop, before_proposal, check_deadline,
};
use crate::gateway_work::WorkRequest;
use crate::job::JobError;
use hellas_auth::ProducerSigningKey;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::SystemTime;

/// One invocation's borrowed runtime context, request, budget, quote, signals and attempt.
pub(crate) struct Run<'a> {
    pub context: &'a commonware_runtime::tokio::Context,
    pub request: &'a WorkRequest,
    /// A direct job's consumer requirements are outside the Compute input.
    pub saved_job: Option<&'a crate::job::Job>,
    pub price: Option<u64>,
    pub quote: Option<DisplayedQuote>,
    pub signer: &'a ProducerSigningKey,
    pub deadline: Option<SystemTime>,
    pub stop: Stop,
    pub proposed: Arc<AtomicBool>,
    pub observers: ExecutionObservers,
    pub deliver: Option<Delivery<'a>>,
    pub attempt: Option<tokio::sync::Mutex<&'a mut ExecutionAttempt>>,
    pub on_healthy: Option<&'a (dyn Fn(u64) + Send + Sync)>,
    pub generation: Option<&'a std::sync::atomic::AtomicU64>,
}

fn pre(error: ExecutionError) -> AttemptError {
    match error {
        ExecutionError::Stopped(stopped) => AttemptError::Stopped(stopped),
        other => AttemptError::PreProposal(Box::new(other)),
    }
}

impl Node {
    /// Invoke `target` under this node's own clock, supervision context and producer key.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn invoke(
        &self,
        target: &Target,
        request: &WorkRequest,
        price: Option<u64>,
        deadline: Option<SystemTime>,
        stop: Stop,
        proposed: Arc<AtomicBool>,
        observers: ExecutionObservers,
        deliver: Option<Delivery<'_>>,
        attempt: Option<&mut ExecutionAttempt>,
    ) -> std::result::Result<Completed, AttemptError> {
        let signer = self
            .producer()
            .map_err(|error| pre(ExecutionError::Local(error.to_string())))?;
        target
            .invoke(Run {
                context: self.context(),
                request,
                saved_job: None,
                price,
                quote: None,
                signer,
                deadline,
                stop,
                proposed,
                observers,
                deliver,
                attempt: attempt.map(tokio::sync::Mutex::new),
                on_healthy: None,
                generation: None,
            })
            .await
    }
}

impl LocalTarget {
    /// The single local execution path for both local Compute and locally hosted Fetch.
    /// Everything before physical admission (`try_admit`) is `AttemptError::PreProposal`;
    /// failures after execution starts are `AttemptError::Committed`. Local work never
    /// writes purchase history, grant markers or retained results.
    pub(crate) async fn invoke(
        &self,
        run: Run<'_>,
    ) -> std::result::Result<Completed, AttemptError> {
        use futures::FutureExt as _;
        let Run {
            context,
            request,
            signer,
            deadline,
            stop,
            proposed,
            observers,
            deliver,
            ..
        } = run;
        check_deadline(context, deadline)?;
        if stop.clone().now_or_never().is_some() {
            return Err(AttemptError::Stopped(RequestStopped::Disconnected));
        }
        let local_policy;
        let (execution, content, input, policy) = match &self.kind {
            LocalKind::Compute { execution, timeout } => {
                let WorkRequest::Job(input, _) = request else {
                    return Err(pre(JobError::Invalid(
                        "local backend needs a Compute job".into(),
                    )
                    .into()));
                };
                local_policy = crate::execution::local::policy(input, *timeout)
                    .map_err(|error| pre(error.into()))?;
                let content = before_proposal(
                    context,
                    deadline,
                    &stop,
                    None,
                    crate::execution::local::prepare(&execution.content, input),
                )
                .await?
                .map_err(pre)?;
                (&execution.backend, content, input.clone(), &local_policy)
            }
            LocalKind::Fetch { execution, policy } => {
                let input = request
                    .admitted(policy, hellas_rpc::Assurance::ProducerSigned, false)
                    .map_err(|error| pre(error.into()))?;
                let content = input.content();
                (execution, content, input, policy)
            }
        };
        let completed = crate::execution::local::run(
            execution,
            content,
            &input,
            policy,
            signer,
            context,
            deadline,
            &stop,
            Some(&proposed),
            observers,
        )
        .await?;
        check_deadline(context, deadline)?;
        completed.deliver(deliver)
    }
}

impl Target {
    /// One crate-private invocation entry across local, grant and paid targets.
    /// Return the selected future directly so each poll does not put another
    /// full dispatch frame on the caller's stack.
    pub(crate) fn invoke<'a, 'run: 'a>(
        &'a self,
        run: Run<'run>,
    ) -> futures::future::BoxFuture<'a, std::result::Result<Completed, AttemptError>> {
        match self {
            Self::Local(local) => Box::pin(local.invoke(run)),
            Self::Grant(grant) => Box::pin(grant.invoke(run)),
            Self::Paid(paid) => Box::pin(paid.invoke(run)),
        }
    }
}

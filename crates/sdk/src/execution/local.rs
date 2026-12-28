//! This machine's executor on the shared execution core: the caller's own
//! policy, no ledger, no session, no transport.
use super::{Completed, ExecutionError, ExecutionObservers, Result, Stop, before_proposal};
use crate::job::{JobError, JobInput};
use hellas_auth::ProducerSigningKey;
use hellas_channel::work::{WorkBackend, admission::WorkAdmission};
use hellas_rpc::protocol::invocation::{InvocationPolicy, Limits, MAX_INVOCATION_BYTES};
use hellas_store::content::{DiskStore, LocalStore, Scope};

#[derive(Clone)]
pub struct LocalExecution {
    /// Spawned with the caller's producer key: it signs its own transcript.
    pub backend: hellas_executor::ExecutorHandle,
    /// Holds the model weights; the job's program is copied in before it runs.
    pub content: DiskStore,
}

/// The caller's own terms for running `input` here: exactly its program,
/// within the protocol's byte bounds and `timeout`.
pub fn policy(
    input: &JobInput,
    timeout: std::time::Duration,
) -> std::result::Result<InvocationPolicy, JobError> {
    let JobInput::Compute {
        evaluator,
        environment,
        plan,
        ..
    } = input
    else {
        return Err(JobError::Invalid(
            "local execution runs Compute jobs".into(),
        ));
    };
    let manifest = environment.manifest(evaluator)?;
    Ok(InvocationPolicy {
        admissions: vec![hellas_rpc::protocol::invocation::Admission::exact(
            &manifest,
            &[],
        )?],
        limits: Limits {
            max_upload_bytes: MAX_INVOCATION_BYTES as u64,
            max_output_bytes: MAX_INVOCATION_BYTES as u64,
            max_steps: plan.step.as_ref().map_or(1, |step| step.stop.max_steps),
            execution_timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        },
    })
}

/// Copy the admitted program into the local model content store.
pub(crate) async fn prepare(
    content_store: &DiskStore,
    input: &JobInput,
) -> Result<(LocalStore, Scope)> {
    let JobInput::Compute {
        environment,
        content: job,
        ..
    } = input
    else {
        return Err(JobError::Invalid("local execution runs Compute jobs".into()).into());
    };
    let content = |error| ExecutionError::Job(JobError::Content(error));
    let root = environment.canonical_bytes().map_err(JobError::from)?;
    hellas_channel::content::upload_object(content_store, &root)
        .await
        .map_err(content)?;
    for source in &environment.sources {
        let bytes = hellas_channel::content::read(
            &job.0,
            &job.1,
            *source,
            hellas_rpc::protocol::invocation::compute::MAX_SOURCE_BYTES,
        )
        .await
        .map_err(content)?;
        hellas_channel::content::upload_object(content_store, &bytes)
            .await
            .map_err(content)?;
    }
    Ok((LocalStore::Disk(content_store.clone()), Scope::Owner))
}

/// Local Compute and Fetch have the same admission, cancellation and signed result path.
#[expect(clippy::too_many_arguments, reason = "shared local execution boundary")]
pub(crate) async fn run(
    backend: &hellas_executor::ExecutorHandle,
    content: (LocalStore, Scope),
    input: &JobInput,
    policy: &InvocationPolicy,
    signer: &ProducerSigningKey,
    context: &commonware_runtime::tokio::Context,
    deadline: Option<std::time::SystemTime>,
    stop: &Stop,
    proposed: Option<&std::sync::atomic::AtomicBool>,
    observers: ExecutionObservers,
) -> std::result::Result<Completed, super::AttemptError> {
    use super::{AttemptError, RequestStopped, check_deadline};
    use futures::FutureExt as _;
    use std::sync::atomic::Ordering;
    let pre = |error: ExecutionError| AttemptError::PreProposal(Box::new(error));
    let committed = |error: ExecutionError| AttemptError::Committed(Box::new(error));
    check_deadline(context, deadline)?;
    if stop.clone().now_or_never().is_some() {
        return Err(AttemptError::Stopped(RequestStopped::Disconnected));
    }
    let key = signer.public_key();
    // The caller's own disk store retains what it runs.
    let prepared = input
        .prepare(
            &input.manifest().map_err(|error| pre(error.into()))?,
            signer,
            rand::random(),
            key,
            policy,
            true,
        )
        .map_err(|error| pre(error.into()))?;
    let facts = policy
        .admit(&prepared, &key)
        .map_err(|error| pre(JobError::from(error).into()))?;
    let work_id = prepared
        .request
        .commitment()
        .map_err(|error| pre(JobError::from(error).into()))?
        .digest();
    let permit = backend
        .try_admit(
            &hellas_channel::work::admission::BackendKey::of(&prepared)
                .map_err(|error| pre(ExecutionError::LocalAdmission(error.to_string())))?,
            key,
        )
        .map_err(|error| pre(ExecutionError::LocalAdmission(error.to_string())))?;
    // Recheck deadline and stop after admission so an expired or cancelled request
    // drops its permit cleanly without setting `proposed` or firing `accepted`.
    if let Err(stopped) = check_deadline(context, deadline) {
        drop(permit);
        return Err(AttemptError::Stopped(stopped));
    }
    if stop.clone().now_or_never().is_some() {
        drop(permit);
        return Err(AttemptError::Stopped(RequestStopped::Disconnected));
    }
    if let Some(proposed) = proposed {
        proposed.store(true, Ordering::Release);
    }
    if let Some(accepted) = &observers.accepted {
        accepted(hellas_rpc::provenance::ExecutionProvenance {
            commitment_id: *work_id.as_bytes(),
            provider: key,
        });
    }
    let events = before_proposal(
        context,
        deadline,
        stop,
        None,
        hellas_channel::work::run_admitted(
            backend,
            prepared.clone(),
            policy,
            facts,
            content,
            WorkAdmission::reserved(permit),
            observers
                .progress
                .unwrap_or_else(|| std::sync::Arc::new(|_| Ok(()))),
        ),
    )
    .await?
    .map_err(|fault| committed(ExecutionError::Local(fault.to_string())))?;
    let verified = prepared
        .verify_admitted_output(policy, facts, &key, &events)
        .map_err(|error| committed(JobError::from(error).into()))?;
    if let Some(observe) = observers.verified {
        observe(policy, facts, &verified.output);
    }
    Ok(Completed {
        work_id,
        output: verified.output,
        transcript: verified.transcript_bytes,
        provider_key: key,
        paid: None,
        live: None,
    })
}

/// The native runtime used by both one-shot jobs and daemon local backends.
#[cfg(feature = "compute")]
pub async fn spawn(
    signer: std::sync::Arc<ProducerSigningKey>,
    mut gpu: hellas_executor::GpuConfig,
    bounds: &crate::daemon_config::Execution,
    context: commonware_runtime::tokio::Context,
) -> std::result::Result<hellas_executor::ExecutorHandle, hellas_executor::ExecutorError> {
    let mut config = hellas_executor::ExecutorSpawnConfig::new(signer, None);
    if let Some(value) = bounds.queue_capacity {
        config.queue_capacity = value;
    }
    if let Some(value) = bounds.session_programs {
        gpu.session_programs = value.get();
    }
    if let Some(value) = bounds.session_asset_bytes {
        gpu.session_asset_bytes = value.get();
    }
    config.gpu_config = Some(gpu);
    hellas_executor::Executor::spawn_configured(config, context).await
}

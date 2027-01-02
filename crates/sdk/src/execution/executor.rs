//! Run one command on one target, holding its request through settlement.
use super::{
    Completed, Delivery, ExecutionError, ExecutionObservers, PaidReceipt, Result, RunControls,
    SessionSource, Stop, before_proposal, hand_over, run_grant, within,
};
use crate::job::Job;
use crate::{
    BackendState,
    gateway_work::WorkRequest,
    grant_client::{GrantClientError, GrantSession},
    paid_client::{OpenIntent, PaidWorkSession},
};
use hellas_auth::{Digest, ProducerSigningKey, hash_tuple};
use hellas_channel::model::bundle::SetupId;
use hellas_channel::work_store::JobPhase;
use hellas_channel::work_store::channel::request::{Request, Status};
use hellas_kernel::Side;
use std::{num::NonZeroU32, sync::Arc};

/// One invocation's lifecycle options, independent of the backend kind.
pub struct Executor {
    backend: crate::Backend,
    pub funding: crate::paid_client::SessionFundingOptions,
    pub attempt: NonZeroU32,
    pub settle: bool,
}

impl crate::Backend {
    pub fn executor(&self) -> Executor {
        Executor {
            backend: self.clone(),
            funding: Default::default(),
            attempt: NonZeroU32::MIN,
            settle: false,
        }
    }
}

impl Executor {
    fn open_request(&self, job: &Job) -> Result<Arc<Request>> {
        let job = job.digest();
        let number = self.attempt.get().to_be_bytes();
        let (database, id) = match &self.backend.state {
            BackendState::Paid(paid) => {
                let config = &paid.options.config;
                (
                    &config.database,
                    hash_tuple(
                        "hellas.paid.request.v1",
                        &[
                            paid.options.provider.to_string().as_bytes(),
                            &config.chain.state_key_bytes(),
                            paid.owner.principal().as_bytes(),
                            job.as_bytes(),
                            &number,
                        ],
                    ),
                )
            }
            BackendState::Grant(grant) => {
                let offer = grant.options.target.offer();
                let client = grant.options.client()?;
                let provider = hellas_client::ProviderAddress::of(&offer.provider)
                    .map_err(GrantClientError::from)?;
                (
                    &grant.options.database,
                    hash_tuple(
                        "hellas.grant.request.v1",
                        &[
                            provider.to_string().as_bytes(),
                            offer.network.as_bytes(),
                            client.principal.as_bytes(),
                            client.node.as_bytes(),
                            &offer.grant.id.0,
                            grant.policy.resource.0.as_bytes(),
                            job.as_bytes(),
                            &number,
                        ],
                    ),
                )
            }
            _ => return Err(ExecutionError::Identity),
        };
        match Request::open(database, id) {
            Ok(request) => Ok(Arc::new(request)),
            Err(hellas_storage::home::DatabaseError::Locked { .. }) => Err(ExecutionError::Running),
            Err(error) => Err(hellas_channel::work_store::WorkStoreError::from(error).into()),
        }
    }

    /// A numbered request holds its lease through delivery and settlement.
    #[expect(
        clippy::too_many_arguments,
        reason = "one invocation's whole lifecycle"
    )]
    pub async fn run(
        mut self,
        context: &commonware_runtime::tokio::Context,
        job: &Job,
        signer: &ProducerSigningKey,
        deadline: Option<std::time::SystemTime>,
        stop: Stop,
        observers: ExecutionObservers,
        deliver: Delivery<'_>,
    ) -> Result<Completed> {
        let local_policy;
        let local = match &mut self.backend.state {
            BackendState::Unavailable(error) => return Err(ExecutionError::Local(error.clone())),
            BackendState::Paid(paid) => {
                paid.options.require_job(job)?;
                None
            }
            BackendState::Grant(grant) => {
                grant
                    .options
                    .target
                    .require_job(job)
                    .map_err(GrantClientError::from)?;
                None
            }
            BackendState::Local { execution, timeout } => {
                job.check_local_requirements()?;
                local_policy = super::local::policy(job.input(), *timeout)?;
                Some((
                    &execution.backend,
                    super::local::prepare(&execution.content, job.input()).await?,
                    &local_policy,
                ))
            }
            BackendState::Fetch { execution, policy } => {
                job.check_local_requirements()?;
                Some((&*execution, job.input().content(), &*policy))
            }
        };
        if let Some((execution, content, policy)) = local {
            let completed = super::local::run(
                execution,
                content,
                job.input(),
                policy,
                signer,
                context,
                deadline,
                &stop,
                observers,
            )
            .await?;
            hand_over(context, deadline, &completed, deliver).await?;
            return Ok(completed);
        }

        Box::pin(async {
            let request = self.open_request(job)?;
            let mut status = within(context, deadline, request.status()).await??;
            let mut completed = loop {
                let open = match status {
                    Status::Finished {
                        work,
                        setup,
                        transcript,
                    } => {
                        break within(context, deadline, self.replay(work, setup, transcript))
                            .await??;
                    }
                    Status::Unclear => return Err(ExecutionError::Unclear),
                    Status::Open { work, setup } => Some((work, setup)),
                    Status::Try => None,
                };
                let proposed = Default::default();
                let controls = (context, deadline, &stop, observers.clone(), &proposed);
                let error =
                    match Box::pin(self.attempt(job, signer, controls, &request, open)).await {
                        Ok(completed) => break completed,
                        Err(error @ ExecutionError::Stopped(_)) => return Err(error),
                        Err(error) => error,
                    };
                // Recovery may have freed the number, or a payment may have been
                // signed before the link failed. Only a returning job gets a new try.
                status = within(context, deadline, request.status()).await??;
                if matches!(status, Status::Open { .. })
                    || (open.is_none() && matches!(status, Status::Try))
                {
                    return Err(error);
                }
            };
            hand_over(context, deadline, &completed, deliver).await?;
            if self.settle
                && let BackendState::Paid(target) = &self.backend.state
                && let Some(paid) = &mut completed.paid
            {
                let receipt = within(
                    context,
                    deadline,
                    crate::paid_client::settle_channel(
                        &target.options,
                        paid.setup_id,
                        target.owner.principal(),
                        &target.settlement_key,
                    ),
                )
                .await??;
                paid.settled = Some(receipt.provider_payout);
            }
            Ok(completed)
        })
        .await
    }

    async fn attempt(
        &self,
        job: &Job,
        signer: &ProducerSigningKey,
        controls: RunControls<'_>,
        request: &Arc<Request>,
        open: Option<(Digest, Option<SetupId>)>,
    ) -> Result<Completed> {
        let (context, deadline, stop, ..) = controls;
        let resume = open.map(|(work, _)| work);
        let numbered = Some((request, resume));
        match &self.backend.state {
            BackendState::Paid(target) => {
                let bound = open.and_then(|(_, setup)| setup);
                let intent = OpenIntent {
                    job: open.is_none().then(|| Box::new(job.clone())),
                    allow_funding: open.is_none(),
                    bound,
                    ..Default::default()
                };
                let open = PaidWorkSession::open_inner(
                    target.options.clone(),
                    target.options.dialer(target.dialer.endpoint.clone()),
                    target.settlement_key.clone(),
                    target.owner.clone(),
                    intent,
                    self.funding.clone(),
                    deadline,
                );
                let mut session = before_proposal(context, deadline, stop, None, open).await??;
                let result = async {
                    if let Some(id) = resume {
                        let recover = async {
                            let phase = session
                                .with_state(|s| s.job_by_id(id).map(|job| job.phase()))
                                .await?;
                            match phase {
                                Some(JobPhase::HalfSigned) => session.answer_pending().await,
                                Some(JobPhase::Ready | JobPhase::Verified) => {
                                    session.recover_job(id).await?;
                                    Ok(false)
                                }
                                Some(_) => Ok(true),
                                None => Ok(false),
                            }
                        };
                        if !before_proposal(context, deadline, stop, None, recover).await?? {
                            return Err(ExecutionError::RecoveryRequired);
                        }
                    }
                    Ok(
                        Box::pin(super::run_paid(&session, job, signer, controls, numbered))
                            .await?,
                    )
                }
                .await;
                session.shutdown().await;
                result
            }
            BackendState::Grant(target) => {
                let open = GrantSession::open(target.options.clone(), target.transport.clone());
                let mut session = before_proposal(context, deadline, stop, None, open).await??;
                if let Some(id) = resume {
                    let book = session.book().await?;
                    if book.pending_proposal() == Some(id) {
                        before_proposal(context, deadline, stop, None, session.recover()).await??;
                        if session.book().await?.job_by_id(id).is_none() {
                            return Err(ExecutionError::RecoveryRequired);
                        }
                    } else if book.job_by_id(id).is_none() {
                        // A new generation cannot say what became of the old job.
                        return Err(ExecutionError::Unclear);
                    }
                }
                Box::pin(run_grant(
                    SessionSource::Direct(&mut session),
                    &WorkRequest::Job(job.input().clone(), job.source_hints().clone()),
                    target.policy.resource,
                    controls,
                    numbered,
                ))
                .await
                .map_err(Into::into)
            }
            _ => Err(ExecutionError::Identity),
        }
    }

    async fn replay(
        &self,
        work: Digest,
        setup: Option<SetupId>,
        transcript: Option<Vec<u8>>,
    ) -> Result<Completed> {
        match &self.backend.state {
            BackendState::Paid(target) => {
                let setup_id = setup.ok_or(ExecutionError::Identity)?;
                let setup = target
                    .options
                    .check_replay(
                        target.owner.principal(),
                        target.settlement_key.party_key(),
                        setup_id,
                    )
                    .await?;
                let descriptor = setup.descriptor();
                let channel = descriptor.channel();
                let receipt = PaidReceipt {
                    price: descriptor.fixed_price(),
                    channel_id: channel.id(),
                    setup_id,
                    settled: None,
                };
                replay(
                    work,
                    transcript.ok_or(ExecutionError::Charged)?,
                    channel.signer(Side::B).to_bytes(),
                    Some(receipt),
                )
            }
            BackendState::Grant(target) => {
                let producer = hellas_authority::model::grant::records::grant_producer(
                    &target.options.target.offer().provider,
                )
                .map_err(GrantClientError::from)?;
                replay(
                    work,
                    transcript.ok_or(ExecutionError::GrantFinished)?,
                    producer.to_bytes(),
                    None,
                )
            }
            _ => Err(ExecutionError::Identity),
        }
    }
}

fn replay(
    work_id: hellas_auth::Digest,
    transcript: Vec<u8>,
    producer: [u8; 33],
    paid: Option<PaidReceipt>,
) -> Result<Completed> {
    let events = hellas_channel::model::work::decode_transcript(&transcript, transcript.len())
        .map_err(std::io::Error::other)?;
    let output = hellas_rpc::protocol::invocation::output::decode_retained(&events)
        .map_err(std::io::Error::other)?;
    Ok(Completed {
        work_id,
        transcript,
        output,
        provider_key: hellas_auth::PublicKey::Secp256k1(producer),
        paid,
    })
}

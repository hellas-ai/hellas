//! One job execution path for caller folders, helpers and gateways.
mod purchase;
use crate::{
    job::{Job, JobError},
    paid_client::{PaidClientError, PaidWorkResult, PaidWorkSession},
};
use hellas_auth::ProducerSigningKey;
use hellas_channel::work::PaidProgress;
pub(crate) use hellas_channel::work_store::channel::purchase::PurchaseState;
use hellas_rpc::ContentRef;
use hellas_rpc::protocol::invocation::PreparedInvocation;
pub(crate) use purchase::PurchaseTarget;
pub use purchase::{PaidAttemptPath, Purchase, PurchaseError};

#[derive(Debug, thiserror::Error)]
pub enum TransactError {
    #[error(transparent)]
    Purchase(#[from] PurchaseError),
    #[error(
        "provider charges {quoted} per job; this job says {requested}. Nothing was signed or paid."
    )]
    Price { quoted: u64, requested: u64 },
    #[error(transparent)]
    Job(#[from] JobError),
    #[error(transparent)]
    Client(#[from] PaidClientError),
    #[error(transparent)]
    Canonical(#[from] hellas_rpc::protocol::value::CanonicalDecodeError),
    #[error("purchase nonce overflow")]
    NonceOverflow,
}
type Result<T> = std::result::Result<T, TransactError>;

pub use hellas_client::work::Accepted;

#[derive(Default)]
pub struct TransactionOptions {
    /// Gateways start a new purchase for each HTTP request. Folder commands
    /// instead resume an unpaid matching authorization after interruption.
    pub new_purchase: bool,
    pub progress: Option<PaidProgress>,
    pub accepted: Option<Accepted>,
}

/// Selects a retained purchase by its signed content commitment. This works for
/// Fetch jobs, whose input is not kept: the caller supplies the original job folder,
/// and the existing authorization supplies the durable purchase counter.
pub(crate) async fn prepare(
    session: &PaidWorkSession,
    job: &Job,
    key: &ProducerSigningKey,
    resume: bool,
    purchase: Option<&Purchase>,
) -> Result<(u64, PreparedInvocation)> {
    session.check_job_trust(job)?;
    let descriptor = session.descriptor();
    let channel = descriptor.channel().id();
    let runner = hellas_auth::PublicKey::Secp256k1(
        descriptor
            .channel()
            .signer(hellas_kernel::Side::B)
            .to_bytes(),
    );
    let policy = descriptor.invocation_policy();
    let request_nonce = |nonce| {
        purchase.map_or_else(
            || job.purchase_nonce(channel, nonce),
            |purchase| purchase.request_nonce(channel, nonce),
        )
    };
    let manifest = job.manifest();
    let prepare = |nonce| {
        job.input().prepare_for(
            &manifest,
            key,
            request_nonce(nonce),
            runner,
            policy,
            true,
            session.assurance(),
        )
    };
    // The jobs a resumed job may be one of.
    let (next, open) = session
        .with_state(|state| {
            (
                state.proposal_nonce_high_water(state.side()).checked_add(1),
                state
                    .jobs()
                    .filter(|entry| {
                        resume
                            && state
                                .channel()
                                .deadlines(entry.authorization())
                                .is_ok_and(|d| {
                                    d.payment.get() >= state.cursor().0
                                        && (entry.phase()
                                            != hellas_channel::work_store::JobPhase::HalfSigned
                                            || d.acceptance.get() >= state.cursor().0)
                                })
                    })
                    .map(|entry| *entry.authorization())
                    .collect::<Vec<_>>(),
            )
        })
        .await?;
    let mut found = None;
    for authorization in open {
        let prepared = prepare(authorization.proposal_nonce)?;
        if hellas_channel::model::work::work_content(ContentRef::for_bytes(
            &prepared.canonical_bytes()?,
        )) == authorization.input_content
        {
            if found.is_some() {
                return Err(PaidClientError::AmbiguousRecovery.into());
            }
            found = Some((authorization.proposal_nonce, prepared));
        }
    }
    if let Some(prepared) = found {
        return Ok(prepared);
    }
    let nonce = next.ok_or(TransactError::NonceOverflow)?;
    Ok((nonce, prepare(nonce)?))
}

/// Boxed rather than an `async fn`: callers nest it under deadlines and
/// selects, and its state must not be composed inline in their futures.
pub fn transact(
    session: &mut PaidWorkSession,
    job: &Job,
    key: &ProducerSigningKey,
    options: TransactionOptions,
) -> impl Future<Output = Result<PaidWorkResult>> {
    Box::pin(transact_inner(session, job, key, options))
}

async fn transact_inner(
    session: &mut PaidWorkSession,
    job: &Job,
    key: &ProducerSigningKey,
    options: TransactionOptions,
) -> Result<PaidWorkResult> {
    let quoted = session.descriptor().fixed_price();
    if quoted != job.price() {
        return Err(TransactError::Price {
            quoted,
            requested: job.price(),
        });
    }
    let (_, prepared) = prepare(session, job, key, !options.new_purchase, None).await?;
    let content = job.content();
    let result = session
        .run_prepared(
            Some((prepared, job.source_hints())),
            &content,
            false,
            options.progress,
            options.accepted,
        )
        .await?
        .ok_or(PaidClientError::MissingState("transaction result"))?;
    Ok(result)
}

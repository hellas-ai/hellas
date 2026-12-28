//! Checks a job's terms and records its purchase before a proposal can leave.
mod purchase;
use crate::{
    job::{Job, JobError},
    paid_client::{PaidClientError, PaidWorkSession},
};
use hellas_auth::ProducerSigningKey;
use hellas_rpc::protocol::invocation::PreparedInvocation;
pub use purchase::PurchaseError;
pub(crate) use purchase::{Purchase, PurchaseTarget};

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

/// Check terms, then record any tracked purchase under the next proposal nonce
/// before that proposal can leave.
pub(crate) async fn begin(
    session: &PaidWorkSession,
    job: &Job,
    key: &ProducerSigningKey,
    purchase: Option<&mut Purchase>,
) -> Result<PreparedInvocation> {
    if let Some(purchase) = purchase.as_deref() {
        purchase.ensure_chain(session)?;
        purchase.ensure_job(job)?;
    }
    let quoted = session.descriptor().fixed_price();
    if quoted != job.price() {
        return Err(TransactError::Price {
            quoted,
            requested: job.price(),
        });
    }
    let nonce = session
        .with_state(|state| state.proposal_nonce_high_water(state.side()))
        .await?
        .checked_add(1)
        .ok_or(TransactError::NonceOverflow)?;
    let prepared = prepare(session, job, key, nonce, purchase.as_deref())?;
    if let Some(purchase) = purchase {
        let request = prepared.request.commitment()?.digest();
        purchase
            .begin(
                session.descriptor().channel().id(),
                session.setup_id(),
                nonce,
                request,
            )
            .await?;
    }
    Ok(prepared)
}

/// The one request `job` makes on this channel under proposal `nonce`.
pub(crate) fn prepare(
    session: &PaidWorkSession,
    job: &Job,
    key: &ProducerSigningKey,
    nonce: u64,
    purchase: Option<&Purchase>,
) -> Result<PreparedInvocation> {
    let channel = session.descriptor().channel();
    let request = match purchase {
        Some(purchase) => purchase.request_nonce(channel.id(), nonce)?,
        None => job.purchase_nonce(channel.id(), nonce),
    };
    let runner = channel.signer(hellas_kernel::Side::B).to_bytes();
    Ok(job.input().prepare_for(
        &job.manifest(),
        key,
        request,
        hellas_auth::PublicKey::Secp256k1(runner),
        session.descriptor().invocation_policy(),
        true,
        session.assurance(),
    )?)
}

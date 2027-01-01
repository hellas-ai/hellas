//! Caller purchase/report state. This contains identifiers only, never input or output.
use super::super::job::Job;
use crate::work_config::WorkConfig;
use hellas_auth::Digest;
use hellas_auth::authority::PrincipalId;
use hellas_channel::model::bundle::SetupId;
use hellas_channel::work_store::channel::purchase::{BoughtJob, PurchaseState};
use hellas_channel::work_store::{Setups, WorkStoreError};
use hellas_kernel::Side;
use hellas_private::{Durability, FileLock};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// A paid attempt location bound to one selected chain before any record opens.
#[derive(Clone, Debug)]
pub struct PaidAttemptPath {
    path: PathBuf,
    durability: Durability,
    setups: Setups,
}

impl PaidAttemptPath {
    pub fn new(
        config: &WorkConfig,
        provider: hellas_client::ProviderAddress,
        owner: PrincipalId,
        job: Digest,
    ) -> Self {
        let client = config.chain.client();
        Self {
            path: client
                .join("purchases")
                .join(provider.to_string())
                .join(hex::encode(owner.as_bytes()))
                .join(format!("{job}.json")),
            durability: client.durability(),
            setups: config.setups(Side::A),
        }
    }

    pub fn with_nonce(&self, nonce: [u8; 16]) -> Self {
        let mut path = self.path.clone();
        path.set_file_name(format!(
            "{}.{}.json",
            path.file_stem().unwrap().to_string_lossy(),
            hex::encode(nonce)
        ));
        Self {
            path,
            ..self.clone()
        }
    }

    pub fn as_path(&self) -> &Path {
        &self.path
    }

    /// The selected store's policy for this attempt's records.
    pub fn durability(&self) -> Durability {
        self.durability
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PurchaseError {
    #[error("another command holds this job's purchase lock")]
    Busy,
    #[error("purchase marker does not describe this job")]
    Identity,
    #[error(transparent)]
    Store(#[from] WorkStoreError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
type Result<T> = std::result::Result<T, PurchaseError>;

/// A record's state is which facts it holds: a target before funding, and a
/// proposal before the request leaves. What became of the proposed job is in
/// its channel's rows.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    job: [u8; 32],
    price: u64,
    attempt_nonce: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<PurchaseTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proposal: Option<Proposal>,
}

/// Written once, before the proposal can leave the process, so recovery reuses
/// this exact nonce and attaches only an acceptance of this exact request.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Proposal {
    channel: [u8; 32],
    setup_id: [u8; 32],
    nonce: u64,
    request_commitment: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PurchaseTarget {
    pub network: String,
    pub provider: hellas_client::ProviderAddress,
}

/// Held from before channel funding until output has been successfully reported.
/// The lock serializes invocations of the same job, including --buy-again.
pub struct Purchase {
    at: PaidAttemptPath,
    _lock: FileLock,
    record: Record,
    /// The job its channel has under the proposal's nonce, as of the last
    /// [`Self::refresh`].
    held: Option<BoughtJob>,
}
impl Purchase {
    pub(crate) fn bound_channel(&self) -> Option<(Digest, SetupId)> {
        self.record.proposal.as_ref().map(|proposal| {
            (
                Digest::from_bytes(proposal.channel),
                SetupId::from_bytes(proposal.setup_id),
            )
        })
    }
    /// Open a caller-owned attempt without clearing a terminal record.
    pub(crate) async fn open_tracked(path: &PaidAttemptPath, job: &Job) -> Result<Self> {
        Self::open_tracked_inner(path, job.digest(), job.price(), true).await
    }

    pub(crate) async fn open_existing_tracked(
        path: &PaidAttemptPath,
        job: Digest,
        price: u64,
    ) -> Result<Self> {
        Self::open_tracked_inner(path, job, price, false).await
    }

    async fn open_tracked_inner(
        at: &PaidAttemptPath,
        job: Digest,
        price: u64,
        create: bool,
    ) -> Result<Self> {
        let parent = at.path.parent().ok_or(PurchaseError::Identity)?;
        at.durability.create_dir_all(parent)?;
        let lock = FileLock::try_acquire(hellas_private::open_lock_beside(&at.path)?)
            .map_err(|_| PurchaseError::Busy)?;
        let (record, created) = match hellas_private::read_bounded_regular_file(&at.path, 4096) {
            Ok(bytes) => (serde_json::from_slice::<Record>(&bytes)?, false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => (
                Record {
                    job: *job.as_bytes(),
                    price,
                    attempt_nonce: rand::random(),
                    target: None,
                    proposal: None,
                },
                true,
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(PurchaseError::Identity);
            }
            Err(error) => return Err(error.into()),
        };
        if record.job != *job.as_bytes() || record.price != price {
            return Err(PurchaseError::Identity);
        }
        let mut purchase = Self {
            at: at.clone(),
            _lock: lock,
            record,
            held: None,
        };
        if created {
            purchase.save(purchase.record.clone())?;
        }
        purchase.refresh().await?;
        Ok(purchase)
    }

    /// Reads how far the proposed job has come from its channel's rows.
    pub(crate) async fn refresh(&mut self) -> Result<()> {
        if let Some(proposal) = &self.record.proposal {
            let setup = SetupId::from_bytes(proposal.setup_id);
            self.held = self.at.setups.bought(setup, proposal.nonce).await?;
        }
        Ok(())
    }

    /// Stands in for a channel this test does not have.
    #[cfg(test)]
    pub(crate) fn hold(&mut self, work: Digest, state: PurchaseState) {
        let proposal = self.record.proposal.as_ref().unwrap();
        self.held = Some(BoughtJob {
            nonce: proposal.nonce,
            work,
            request: Digest::from_bytes(proposal.request_commitment),
            state,
        });
    }

    /// The job this attempt proposed, once its channel has it.
    fn bought(&self) -> Option<&BoughtJob> {
        let proposal = self.record.proposal.as_ref()?;
        self.held
            .as_ref()
            .filter(|job| *job.request.as_bytes() == proposal.request_commitment)
    }

    /// `None` before the channel has the proposal.
    pub(crate) fn state(&self) -> Option<PurchaseState> {
        self.held?;
        // The attempt's nonce is written here before the channel signs with
        // it. A channel that used it for another request never signed this one.
        Some(
            self.bought()
                .map_or(PurchaseState::NotAccepted, |job| job.state),
        )
    }

    pub(crate) fn ended(&self) -> bool {
        !matches!(
            self.state(),
            None | Some(PurchaseState::Proposed | PurchaseState::Accepted)
        )
    }

    /// The attempt reads what became of its job from this home's channels.
    pub(crate) fn ensure_home(&self, config: &WorkConfig) -> Result<()> {
        if self.at.setups != config.setups(Side::A) {
            return Err(PurchaseError::Identity);
        }
        Ok(())
    }

    /// Bind a target before funding. Returns true only when this handle wrote
    /// a new binding; an existing binding never authorizes fresh funding.
    pub(crate) fn bind_target(&mut self, target: PurchaseTarget) -> Result<bool> {
        match &self.record.target {
            None => {
                self.save(Record {
                    target: Some(target),
                    ..self.record.clone()
                })?;
                Ok(true)
            }
            Some(held) if *held == target => Ok(false),
            Some(_) => Err(PurchaseError::Identity),
        }
    }

    pub(crate) fn has_target(&self) -> bool {
        self.record.target.is_some()
    }
    pub(crate) fn matches_target(&self, target: &PurchaseTarget) -> bool {
        self.record.target.as_ref() == Some(target)
    }
    /// The proposed job, once the provider accepted it or it ended.
    pub(crate) fn work_id(&self) -> Option<Digest> {
        self.bought()
            .filter(|job| job.state != PurchaseState::Proposed)
            .map(|job| job.work)
    }

    /// A recorded proposal is an irrevocable intent for tracked attempts.
    pub(crate) fn has_proposal_intent(&self) -> bool {
        self.record.proposal.is_some()
    }

    pub(super) fn request_nonce(&self, channel: Digest, nonce: u64) -> [u8; 32] {
        crate::job::purchase_nonce(
            Digest::from_bytes(self.record.job),
            channel,
            nonce,
            Some(&self.record.attempt_nonce),
        )
    }

    /// Check a session's channel against the target and any recorded proposal.
    /// Before a proposal, any retained channel to the target may serve it.
    pub(crate) fn ensure_channel(&self, channel: Digest, setup_id: SetupId) -> Result<()> {
        if self.record.target.is_none()
            || self
                .bound_channel()
                .is_some_and(|bound| bound != (channel, setup_id))
        {
            return Err(PurchaseError::Identity);
        }
        Ok(())
    }

    /// Channel, setup_id, nonce and its exact request binding must survive
    /// together, before any proposal can leave the process.
    pub(crate) fn begin(
        &mut self,
        channel: Digest,
        setup_id: SetupId,
        nonce: u64,
        request_commitment: Digest,
    ) -> Result<()> {
        if self.record.target.is_none() {
            return Err(PurchaseError::Identity);
        }
        let proposal = Proposal {
            channel: *channel.as_bytes(),
            setup_id: setup_id.to_bytes(),
            nonce,
            request_commitment: *request_commitment.as_bytes(),
        };
        match &self.record.proposal {
            None => self.save(Record {
                proposal: Some(proposal),
                ..self.record.clone()
            }),
            Some(held) if *held == proposal => Ok(()),
            Some(_) => Err(PurchaseError::Identity),
        }
    }

    /// The selected store's policy, shared by this attempt's sidecars.
    pub(crate) fn durability(&self) -> Durability {
        self.at.durability
    }

    fn save(&mut self, record: Record) -> Result<()> {
        self.at.durability.write_atomically(
            &self.at.path,
            ".writing",
            &serde_json::to_vec(&record)?,
        )?;
        self.record = record;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_channel::model::work::work_id;

    /// An attempt in the home that `path` is in, on the channel fixture's chain.
    fn tracked(path: &Path) -> PaidAttemptPath {
        PaidAttemptPath {
            path: path.to_owned(),
            durability: Durability::default(),
            setups: hellas_channel::test_support::channel::setups(path.parent().unwrap(), Side::A),
        }
    }

    fn target() -> PurchaseTarget {
        PurchaseTarget {
            network: "fixture".into(),
            provider: hellas_client::ProviderAddress {
                enrollment: hellas_rpc::ContentId::hash(b"provider"),
                node: iroh::SecretKey::from_bytes(&[1; 32]).public(),
            },
        }
    }

    #[tokio::test]
    async fn an_unaccepted_purchase_reopens_unpaid_after_its_terminal_is_pruned() {
        use crate::execution::{Acceptance, ExecutionAttempt, Payment};
        use hellas_channel::test_support::channel as fixture;
        use hellas_channel::work_store::ChannelRecord;

        let root = tempfile::tempdir().unwrap();
        let ready = fixture::ready();
        let auth = fixture::authorization();
        let work = work_id(ready.channel(), &auth);
        let job = Job::from_input(auth.price, job().input().clone()).unwrap();
        let base = tracked(&root.path().join("selected.json"));
        let selected = [1; 16];
        let path = base.with_nonce(selected);
        std::fs::write(
            base.as_path().with_extension("latest"),
            hex::encode(selected),
        )
        .unwrap();
        {
            let mut purchase = Purchase::open_tracked(&path, &job).await.unwrap();
            purchase.bind_target(target()).unwrap();
            purchase
                .begin(
                    ready.channel().id(),
                    ready.channel().edge().into(),
                    auth.proposal_nonce,
                    auth.request_commitment,
                )
                .unwrap();
        }
        let mut store = fixture::store_at(root.path(), &ready, Side::A, fixture::CURSOR).await;
        fixture::commit(
            &mut store,
            ChannelRecord::JobProposed {
                authorization: auth,
                client_signature: fixture::client()
                    .sign(ready.channel().job_consent(work, Side::A)),
                prepared_input: fixture::bundle_bytes(fixture::NONCE).into(),
            },
        )
        .await;
        let deadlines = ready.channel().deadlines(&auth).unwrap();
        fixture::advance(
            &mut store,
            deadlines
                .payment
                .get()
                .max(deadlines.terminal.get() + ready.channel().payment_terms().timing.evidence)
                + 1,
        )
        .await;
        assert!(store.state().terminal_by_id(work).is_none());
        let previous = ExecutionAttempt::open_existing_paid(&path, job.input(), job.price())
            .await
            .unwrap();
        let facts = previous.inspect().unwrap();
        assert_eq!(
            (facts.work, facts.acceptance, facts.payment),
            (Some(work), Acceptance::Rejected, Payment::Unpaid)
        );
        drop(previous);
        let next = crate::home::select_attempt(&base, &job, false)
            .await
            .unwrap();
        assert!(next.inspect().unwrap().work.is_none());
    }

    #[tokio::test]
    async fn tracked_target_and_proposal_bindings_cannot_change() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("purchase");
        let job = job();
        let channel = Digest::from_bytes([1; 32]);
        let setup_id = SetupId::from_bytes([2; 32]);
        {
            let mut attempt = Purchase::open_tracked(&tracked(&path), &job).await.unwrap();
            assert!(attempt.bind_target(target()).unwrap());
            assert!(!attempt.bind_target(target()).unwrap());
            let mut other = target();
            other.network = "other".into();
            assert!(attempt.bind_target(other).is_err());
        }
        let mut attempt = Purchase::open_tracked(&tracked(&path), &job).await.unwrap();
        assert!(!attempt.bind_target(target()).unwrap());
        assert!(!attempt.has_proposal_intent());
        attempt
            .begin(channel, setup_id, 3, Digest::from_bytes([4; 32]))
            .unwrap();
        attempt.ensure_channel(channel, setup_id).unwrap();
        assert!(
            attempt
                .ensure_channel(Digest::from_bytes([8; 32]), setup_id)
                .is_err()
        );
        let before = std::fs::read(&path).unwrap();
        assert!(
            attempt
                .begin(channel, setup_id, 3, Digest::from_bytes([5; 32]))
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        drop(attempt);
        assert!(
            Purchase::open_tracked(&tracked(&path), &job)
                .await
                .unwrap()
                .has_proposal_intent()
        );
    }

    #[tokio::test]
    async fn tracked_request_nonces_are_stable_and_distinguish_identical_attempts() {
        let root = tempfile::tempdir().unwrap();
        let job = job();
        let channel = Digest::from_bytes([1; 32]);
        let path = root.path().join("first");
        let first = Purchase::open_tracked(&tracked(&path), &job).await.unwrap();
        let nonce = first.request_nonce(channel, 1);
        drop(first);
        let reopened = Purchase::open_existing_tracked(&tracked(&path), job.digest(), job.price())
            .await
            .unwrap();
        assert_eq!(reopened.request_nonce(channel, 1), nonce);
        let second = Purchase::open_tracked(&tracked(&root.path().join("second")), &job)
            .await
            .unwrap();
        assert_ne!(second.request_nonce(channel, 1), nonce);
    }

    #[tokio::test]
    async fn markers_follow_the_selected_store_durability() {
        let passkey = hellas_kernel::SoftPasskey::from_secret_scalar([1; 32]).unwrap();
        let owner = PrincipalId::from_public_key(hellas_auth::PublicKey::P256(
            passkey.party_key().to_bytes(),
        ))
        .unwrap();
        let provider = hellas_client::ProviderAddress {
            enrollment: hellas_rpc::ContentId::hash(b"provider"),
            node: iroh::SecretKey::from_bytes(&[1; 32]).public(),
        };
        let job = job();
        for durability in [Durability::Crash, Durability::Power] {
            let root = tempfile::tempdir().unwrap();
            let config = WorkConfig::for_chain(
                hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet),
                &hellas_private::StoreLocation::from_home(root.path(), durability),
            )
            .unwrap();
            let path =
                PaidAttemptPath::new(&config, provider, owner, job.digest()).with_nonce([1; 16]);
            let purchase = Purchase::open_tracked(&path, &job).await.unwrap();
            assert_eq!(purchase.durability(), durability);
            assert!(path.as_path().is_file());
        }
    }

    fn job() -> Job {
        Job::fetch(hellas_rpc::fetch::FetchTarget::Generic,
20, hellas_rpc::FetchContract::http().unwrap(), "http".into(), "request".into(), br#"{"url":"https://example.test/private-input-sentinel","method":"GET","tls":{"roots":{"mode":"web_pki"}},"max_response_bytes":4096}"#.to_vec(), hellas_rpc::Assurance::ProducerSigned).unwrap()
    }
}

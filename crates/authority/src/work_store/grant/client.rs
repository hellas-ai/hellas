//! One proposal writer per grant channel. Bodies are never persisted; an
//! uncertain acceptance survives restart and cannot be replaced by a new nonce.
mod rows;

use super::db::{Database, Owner, uint};
use super::{GrantChannelState, NodeStoreError, Serialize, Signature, SignedResult};
use crate::model::grant::records::{check_grant_provider, grant_producer};
use crate::model::grant::{
    GrantJobAuthorizationV1, grant_channel_id, grant_work_id,
    records::{GrantError, SignedOffer},
};
use hellas_auth::authority::UnixMillis;
use hellas_auth::{Digest, ProducerSigningKey, PublicKey};
use hellas_channel::job::WorkContext;
use hellas_channel::model::work::PrivateRecord;
use hellas_channel::work_store::channel::funding::GrantFunding;
use hellas_channel::work_store::{Applied, JobBook, JobPhase, JobState, Role, StorageError};
use hellas_kernel::NetworkId;
use hellas_private::StoreLocation;
use hellas_rpc::OutputEventEnvelope;
use hellas_rpc::ProviderEnrollmentBundle;
use hellas_rpc::protocol::invocation::{InvocationPolicy, PreparedInvocation};
use hellas_rpc::protocol::value::{decode_canonical_bounded, encode_bounded};

const MAX_JOBS: usize = 256;
const MAX_FIELD_BYTES: usize = 4 << 20;

pub struct GrantClientStore {
    db: Database,
    revision: u64,
    directory: StoreLocation,
    context: WorkContext,
    channel: GrantChannelState,
    provider: ProviderEnrollmentBundle,
    state: ClientState,
}
#[derive(Clone, Debug, Default, PartialEq)]
struct ClientState {
    book: JobBook<GrantFunding>,
    now: UnixMillis,
}
/// Verified local facts for one grant work ID, read without opening a writer.
pub struct GrantWorkInspection {
    pub authorization: GrantJobAuthorizationV1,
    pub selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
    pub phase: JobPhase,
    pub result: Option<SignedResult>,
    pub pending: bool,
}
enum Change {
    Proposed {
        selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
        authorization: GrantJobAuthorizationV1,
        signature: Signature,
    },
    Exchange {
        work: Digest,
        pending: bool,
    },
    Accepted {
        work: Digest,
        signature: Signature,
    },
    Result {
        work: Digest,
        signed: SignedResult,
    },
    Clock,
    /// The provider's authenticated stale-nonce refusal named this
    /// high-water mark; proposals resume above it.
    NonceAdvanced {
        high_water: u64,
    },
}
struct StoredJob {
    selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
    authorization: GrantJobAuthorizationV1,
    client_signature: Signature,
    provider_signature: Option<Signature>,
    result: Option<SignedResult>,
}
impl GrantClientStore {
    /// Release the client writer before this channel is reopened.
    pub async fn close(&mut self) {
        self.db.close().await;
    }

    fn binding(&self) -> Binding {
        Binding {
            context: self.context,
            channel: self.channel.clone(),
        }
    }

    /// Verify a job using a consistent read without ticking the clock.
    pub async fn inspect_work(
        directory: &StoreLocation,
        network: NetworkId,
        provider: ProviderEnrollmentBundle,
        channel: GrantChannelState,
        work: Digest,
    ) -> Result<Option<GrantWorkInspection>, NodeStoreError> {
        let context = bind(network, &provider, &channel)?;
        let mut db = Database::inspect(directory, Owner::Client).await?;
        let (state, _) = Binding { context, channel }
            .read(&mut db)
            .await?
            .ok_or(NodeStoreError::Malformed)?;
        Ok(state.book.job_by_id(work).map(|job| GrantWorkInspection {
            authorization: *job.authorization(),
            selection: job.selection,
            phase: job.phase(),
            result: job.result().map(|(result, signature)| SignedResult {
                result: *result,
                signature: *signature,
            }),
            pending: state.book.pending_proposal() == Some(work),
        }))
    }
    /// The channel's node key, which this client's credential is bound to,
    /// signs every proposal on behalf of the channel's principal.
    pub async fn open(
        directory: &StoreLocation,
        network: NetworkId,
        provider: ProviderEnrollmentBundle,
        channel: GrantChannelState,
        now: UnixMillis,
    ) -> Result<Self, NodeStoreError> {
        let context = bind(network, &provider, &channel)?;
        let mut db = Database::open(directory, Owner::Client, true).await?;
        let binding = Binding { context, channel };
        let (state, revision) = match binding.read(db.connection()?).await? {
            Some(saved) => saved,
            None => {
                let state = ClientState::default();
                let revision = binding.save(&mut db, None, &state).await?;
                (state, revision)
            }
        };
        let mut store = Self {
            db,
            revision,
            directory: directory.clone(),
            context,
            channel: binding.channel,
            provider,
            state,
        };
        store.tick(now).await?;
        Ok(store)
    }

    /// Reconcile the same channel before processing a retry. Never replace a
    /// missing database or resume an explicitly closed writer.
    async fn reopen_if_poisoned(&mut self) -> Result<(), NodeStoreError> {
        self.db.connection()?;
        if self.db.check_authority().is_err() {
            self.db.close().await;
            let mut db = Database::open(&self.directory, Owner::Client, false).await?;
            (self.state, self.revision) = self
                .binding()
                .read(db.connection()?)
                .await?
                .ok_or(NodeStoreError::Malformed)?;
            self.db = db;
        }
        Ok(())
    }
    pub fn context(&self) -> WorkContext {
        self.context
    }
    pub fn channel(&self) -> &GrantChannelState {
        &self.channel
    }
    pub fn book(&self) -> &JobBook<GrantFunding> {
        &self.state.book
    }
    pub fn now(&self) -> UnixMillis {
        self.state.now
    }
    pub fn next_nonce(&self) -> Result<u64, NodeStoreError> {
        self.db.check_authority()?;
        if self.book().pending_proposal().is_some() {
            return Err(hellas_channel::work_store::ChannelStateError::Conflict {
                what: "unanswered proposal",
            }
            .into());
        }
        self.book()
            .proposal_nonce_high_water(())
            .checked_add(1)
            .ok_or_else(|| GrantError::StateCapacity.into())
    }
    /// Durably move the proposal nonce up to a provider's high-water mark,
    /// read from its authenticated stale-nonce refusal, so the next proposal
    /// is `high_water + 1`. The nonces skipped were never this channel's
    /// jobs. Refused while a proposal is unanswered, below the current mark,
    /// and at a mark that leaves no next nonce.
    pub async fn advance_nonce(
        &mut self,
        high_water: u64,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.reopen_if_poisoned().await?;
        if high_water == self.book().proposal_nonce_high_water(()) {
            return Ok(());
        }
        self.commit(now, Change::NonceAdvanced { high_water }).await
    }
    /// Validates the current private Offer and the exact input before the
    /// signature becomes durable. Retrying uses `resume`, never this method.
    pub async fn propose(
        &mut self,
        offer: &SignedOffer,
        authorization: GrantJobAuthorizationV1,
        input: &PreparedInvocation,
        signer: &ProducerSigningKey,
        now: UnixMillis,
        proposed: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Signature, NodeStoreError> {
        self.reopen_if_poisoned().await?;
        let now = now.max(self.now());
        let verified = SignedOffer::decode(&offer.encode()?, now)?;
        let offer = verified.offer();
        let a = &authorization;
        if offer.network != self.context.network
            || offer.provider != self.provider
            || offer.channel(self.channel.client) != self.channel.id
            || offer.grant.id != a.grant_id
            || offer.grant.revision != a.grant_revision
            || offer.generation != a.generation
        {
            return Err(GrantError::Audience.into());
        }
        offer.grant.admit()?;
        if now > a.acceptance_deadline_ms
            || a.terminal_deadline_ms.0.saturating_sub(now.0) > offer.grant.max_job_millis.get()
        {
            return Err(GrantError::Expired.into());
        }
        if a.proposal_nonce != self.next_nonce()? {
            return Err(GrantError::Malformed.into());
        }
        let policy = offer
            .grant
            .policies
            .iter()
            .find(|p| {
                p.resource == a.resource_id
                    && p.revision == a.resource_revision
                    && p.pricing.revision == a.pricing_revision
                    && hellas_channel::job::policy_digest(
                        self.context.network,
                        self.context.channel,
                        &p.invocation_policy,
                    )
                    .ok()
                        == Some(a.work_policy_digest)
            })
            .ok_or(GrantError::OutOfScope)?;
        let facts = hellas_channel::job::check_input(
            &self.context,
            &a.into(),
            &policy.invocation_policy,
            input,
        )?;
        if signer.public_key() != PublicKey::Secp256k1(self.context.client.to_bytes()) {
            return Err(GrantError::Signature.into());
        }
        let signature = signer
            .sign_digest(grant_work_id(self.context.network, a))
            .map_err(|_| GrantError::Signature)?;
        if let Some(proposed) = proposed {
            proposed.store(true, std::sync::atomic::Ordering::Release);
        }
        self.commit(
            now,
            Change::Proposed {
                selection: facts.fetch(),
                authorization,
                signature,
            },
        )
        .await?;
        Ok(signature)
    }
    /// An unanswered proposal survives restart. A lookup can recover the
    /// provider's signature immediately. A refusal is conclusive only when
    /// the lookup starts after the signed acceptance deadline.
    pub async fn resume(&mut self, work: Digest, now: UnixMillis) -> Result<(), NodeStoreError> {
        self.commit(
            now,
            Change::Exchange {
                work,
                pending: true,
            },
        )
        .await
    }
    /// Call only for a decoded, authenticated refusal. A timeout or transport
    /// error is not a refusal and must leave the pending proposal intact.
    pub async fn refused(&mut self, work: Digest, now: UnixMillis) -> Result<(), NodeStoreError> {
        self.commit(
            now,
            Change::Exchange {
                work,
                pending: false,
            },
        )
        .await
    }
    pub async fn accepted(
        &mut self,
        work: Digest,
        signature: Signature,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(now, Change::Accepted { work, signature }).await
    }
    /// Recover the admitted product from the buyer's co-signed proposal.
    pub fn accepted_facts(
        &self,
        work: Digest,
        policy: &InvocationPolicy,
        input: &PreparedInvocation,
    ) -> Result<hellas_rpc::protocol::invocation::AdmissionFacts, NodeStoreError> {
        let job = self
            .book()
            .job_by_id(work)
            .ok_or(GrantError::Unauthorized)?;
        let a = job.authorization();
        let Some(selection) = job.selection else {
            return Ok(hellas_channel::job::check_input(
                &self.context,
                &a.into(),
                policy,
                input,
            )?);
        };
        if hellas_channel::job::policy_digest(self.context.network, self.context.channel, policy)?
            != a.work_policy_digest
            || hellas_channel::job::bound_prepared_input_digest(
                self.context.network,
                self.context.channel,
                input,
            )? != a.prepared_input_digest
        {
            return Err(GrantError::OutOfScope.into());
        }
        policy
            .accepted_fetch(input, selection)
            .map_err(hellas_channel::model::work::PaidWorkError::from)
            .map_err(Into::into)
    }
    /// Verifies the signed transcript live, then persists only its bound result.
    pub async fn complete(
        &mut self,
        work: Digest,
        policy: &InvocationPolicy,
        input: &PreparedInvocation,
        events: &[OutputEventEnvelope],
        signed: SignedResult,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let facts = self.accepted_facts(work, policy, input)?;
        if hellas_channel::job::admitted_terminal_result(
            &self.context,
            work,
            policy,
            input,
            events,
            facts,
        )?
        .0 != signed.result
        {
            return Err(GrantError::OutOfScope.into());
        }
        self.commit(now, Change::Result { work, signed }).await
    }
    pub async fn tick(&mut self, now: UnixMillis) -> Result<(), NodeStoreError> {
        self.reopen_if_poisoned().await?;
        if now > self.now() {
            self.commit(now, Change::Clock).await?;
        }
        Ok(())
    }
    /// Retire only after the provider confirms cancellation. The nonce stays spent.
    pub async fn cancelled(&mut self, work: Digest) -> Result<(), NodeStoreError> {
        self.reopen_if_poisoned().await?;
        if self
            .book()
            .job_by_id(work)
            .is_some_and(|job| job.phase() == JobPhase::Accepted)
        {
            let mut state = self.state.clone();
            state.book.jobs.remove(&work);
            self.publish(state).await?;
        }
        Ok(())
    }

    async fn publish(&mut self, state: ClientState) -> Result<(), NodeStoreError> {
        self.revision = self
            .binding()
            .save(&mut self.db, Some((&self.state, self.revision)), &state)
            .await?;
        self.state = state;
        Ok(())
    }

    async fn commit(&mut self, now: UnixMillis, change: Change) -> Result<(), NodeStoreError> {
        self.reopen_if_poisoned().await?;
        let mut candidate = self.state.clone();
        if matches!(change, Change::Proposed { .. }) && candidate.book.jobs.len() >= MAX_JOBS {
            let pending = candidate.book.pending_proposal();
            candidate.book.jobs.retain(|id, job| {
                Some(*id) == pending
                    || !matches!(job.phase(), JobPhase::HalfSigned | JobPhase::Ready)
            });
        }
        self.binding()
            .apply(&mut candidate, now.max(self.now()), &change)?;
        if candidate.book.jobs.len() > MAX_JOBS {
            return Err(GrantError::StateCapacity.into());
        }
        if candidate != self.state {
            self.publish(candidate).await?;
            #[cfg(feature = "test-support")]
            super::db::after_commit(
                self.db.path_ref(),
                match change {
                    Change::Proposed { .. } => "Proposed",
                    Change::NonceAdvanced { .. } => "NonceAdvanced",
                    Change::Clock => "Clock",
                    Change::Exchange { .. } => "Exchange",
                    Change::Accepted { .. } => "Accepted",
                    Change::Result { .. } => "Result",
                },
            )
            .await;
        }
        Ok(())
    }
}
struct Binding {
    context: WorkContext,
    channel: GrantChannelState,
}
impl Binding {
    fn check_selection(
        selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
        result: &SignedResult,
    ) -> Result<(), NodeStoreError> {
        if let Some(selected) = selection
            && selected
                .commitment()
                .map_err(|_| NodeStoreError::Malformed)?
                != result.result.route_commitment
        {
            return Err(GrantError::Signature.into());
        }
        Ok(())
    }

    fn check_job(
        &self,
        a: &GrantJobAuthorizationV1,
        signature: &Signature,
    ) -> Result<Digest, NodeStoreError> {
        if a.channel_id != self.channel.id
            || a.generation != self.channel.generation
            || a.grant_id != self.channel.grant
            || a.grant_revision.0 == 0
            || a.resource_revision.0 == 0
            || a.pricing_revision.0 == 0
            || a.proposal_nonce == 0
            || a.acceptance_deadline_ms >= a.terminal_deadline_ms
            || a.terminal_deadline_ms >= a.delivery_deadline_ms
            || a.delivery_deadline_ms.0 - a.terminal_deadline_ms.0 > 300_000
        {
            return Err(GrantError::Malformed.into());
        }
        let id = grant_work_id(self.context.network, a);
        verify(self.context.client, signature, id)?;
        Ok(id)
    }
    fn apply(
        &self,
        state: &mut ClientState,
        now: UnixMillis,
        change: &Change,
    ) -> Result<Applied, NodeStoreError> {
        if now < state.now {
            return Err(NodeStoreError::Malformed);
        }
        state.now = now;
        let changed = match change {
            Change::Proposed {
                selection,
                authorization: a,
                signature,
            } => {
                let id = self.check_job(a, signature)?;
                if now > a.acceptance_deadline_ms {
                    return Err(GrantError::Expired.into());
                }
                state.book.propose(
                    JobState {
                        selection: *selection,
                        authorization: *a,
                        work_id: id,
                        prepared_input: bytes::Bytes::new(),
                        client_signature: *signature,
                        provider_signature: None,
                        phase: JobPhase::HalfSigned,
                        result: None,
                        transcript: bytes::Bytes::new(),
                    },
                    Role::Client,
                )?
            }
            Change::Exchange { work, pending } => state.book.proposal_exchange(*work, *pending)?,
            Change::Accepted { work, signature } => {
                verify(self.context.provider, signature, *work)?;
                state.book.accept(*work, *signature)?
            }
            Change::Result { work, signed } => {
                let job = state
                    .book
                    .job_by_id(*work)
                    .ok_or(GrantError::Unauthorized)?;
                Self::check_selection(job.selection, signed)?;
                if signed.result.work_id != *work {
                    return Err(GrantError::Malformed.into());
                }
                verify(
                    self.context.provider,
                    &signed.signature,
                    signed
                        .result
                        .digest(self.context.network, self.context.channel),
                )?;
                if let Some(old) = state.book.job_by_id(*work).and_then(|j| j.result()) {
                    if old != &(signed.result, signed.signature) {
                        return Err(GrantError::Signature.into());
                    }
                    Applied::Redundant
                } else {
                    state.book.record_result(
                        *work,
                        signed.result,
                        signed.signature,
                        bytes::Bytes::new(),
                    )?
                }
            }
            Change::Clock => Applied::Changed,
            Change::NonceAdvanced { high_water } => {
                if state.book.pending_proposal().is_some() {
                    return Err(hellas_channel::work_store::ChannelStateError::Conflict {
                        what: "unanswered proposal",
                    }
                    .into());
                }
                if *high_water <= state.book.proposal_nonce_high_water(()) {
                    return Err(NodeStoreError::Malformed);
                }
                if high_water.checked_add(1).is_none() {
                    return Err(GrantError::StateCapacity.into());
                }
                state.book.proposal_nonces.insert((), *high_water);
                Applied::Changed
            }
        };
        let pending = state.book.pending_proposal();
        state.book.jobs.retain(|id, j| {
            Some(*id) == pending || j.authorization.delivery_deadline_ms >= state.now
        });
        Ok(changed)
    }
    fn restore_job(
        &self,
        state: &mut ClientState,
        j: StoredJob,
        nonce: u64,
    ) -> Result<Digest, NodeStoreError> {
        let id = self.check_job(&j.authorization, &j.client_signature)?;
        if j.authorization.proposal_nonce > nonce || state.book.jobs.contains_key(&id) {
            return Err(NodeStoreError::Malformed);
        }
        if let Some(signature) = j.provider_signature {
            verify(self.context.provider, &signature, id)?;
        }
        if let Some(signed) = &j.result {
            Self::check_selection(j.selection, signed)?;
            if j.provider_signature.is_none() || signed.result.work_id != id {
                return Err(NodeStoreError::Malformed);
            }
            verify(
                self.context.provider,
                &signed.signature,
                signed
                    .result
                    .digest(self.context.network, self.context.channel),
            )?;
        }
        let phase = if j.result.is_some() {
            JobPhase::Ready
        } else if j.provider_signature.is_some() {
            JobPhase::Accepted
        } else {
            JobPhase::HalfSigned
        };
        state.book.jobs.insert(
            id,
            JobState {
                selection: j.selection,
                authorization: j.authorization,
                work_id: id,
                prepared_input: bytes::Bytes::new(),
                client_signature: j.client_signature,
                provider_signature: j.provider_signature,
                phase,
                result: j.result.map(|s| (s.result, s.signature)),
                transcript: bytes::Bytes::new(),
            },
        );
        Ok(id)
    }
}

fn bind(
    network: NetworkId,
    provider: &ProviderEnrollmentBundle,
    channel: &GrantChannelState,
) -> Result<WorkContext, NodeStoreError> {
    check_grant_provider(provider)?;
    if channel.id
        != grant_channel_id(
            network,
            provider.content_id(),
            channel.grant,
            channel.client,
            channel.generation,
        )
    {
        return Err(GrantError::Generation.into());
    }
    Ok(WorkContext {
        network,
        channel: channel.id.0,
        client: channel.client.signer(),
        provider: grant_producer(provider)?,
    })
}
fn verify(
    key: hellas_kernel::Key,
    signature: &Signature,
    digest: Digest,
) -> Result<(), NodeStoreError> {
    hellas_auth::signature::verify_digest_signature(
        &PublicKey::Secp256k1(key.to_bytes()),
        signature,
        digest,
    )
    .map_err(|_| GrantError::Signature.into())
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, NodeStoreError> {
    encode_bounded(value, MAX_FIELD_BYTES).map_err(Into::into)
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, NodeStoreError> {
    decode_canonical_bounded(bytes, MAX_FIELD_BYTES).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        channel_client, network, principal, proposal, setup, software_enrollment,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    impl GrantClientStore {
        pub(crate) fn commit_count(&self) -> u64 {
            self.revision
        }

        pub(crate) async fn pause_next_statement(
            &mut self,
        ) -> (
            tokio::sync::oneshot::Receiver<()>,
            std::sync::mpsc::Sender<()>,
        ) {
            self.db.pause_next_statement().await
        }

        pub(crate) async fn resume_statements(&mut self, release: std::sync::mpsc::Sender<()>) {
            self.db.resume_statements(release).await;
        }
    }

    static DECODED: AtomicBool = AtomicBool::new(false);
    #[derive(Serialize)]
    struct Probe;
    impl<'de> serde::Deserialize<'de> for Probe {
        fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
            DECODED.store(true, Ordering::SeqCst);
            Err(serde::de::Error::custom("decoder probe"))
        }
    }

    #[test]
    fn oversized_client_records_are_refused_before_deserialization() {
        for (length, called) in [(MAX_FIELD_BYTES + 1, false), (MAX_FIELD_BYTES, true)] {
            DECODED.store(false, Ordering::SeqCst);
            assert!(decode::<Probe>(&vec![0; length]).is_err());
            assert_eq!(DECODED.load(Ordering::SeqCst), called, "{length}");
        }
    }

    struct ClientFixture {
        location: StoreLocation,
        template: GrantJobAuthorizationV1,
        _provider: crate::work_store::grant::NodeStore,
        _directory: tempfile::TempDir,
    }

    impl ClientFixture {
        async fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let (provider, _) = setup(&directory.path().join("provider")).await;
            let (template, _, _) = proposal(&provider, 1);
            Self {
                location: StoreLocation::for_test(&directory.path().join("client")),
                template,
                _provider: provider,
                _directory: directory,
            }
        }

        async fn open(&self, now: u64) -> Result<GrantClientStore, NodeStoreError> {
            let channel = GrantChannelState {
                id: self.template.channel_id,
                grant: self.template.grant_id,
                generation: 0,
                client: channel_client(principal(1).0),
            };
            GrantClientStore::open(
                &self.location,
                network(),
                software_enrollment(2, [2; 32]),
                channel,
                UnixMillis(now),
            )
            .await
        }
    }

    async fn finish(store: &mut GrantClientStore, work: Digest) {
        use hellas_channel::model::work::{WorkResult, WorkResultOutcome};
        let result = WorkResult {
            work_id: work,
            terminal_transcript_commitment: Digest::hash(b"terminal"),
            canonical_output_digest: Digest::hash(b"output"),
            outcome: WorkResultOutcome::Finished,
            transcript_content: hellas_channel::model::work::work_content(
                hellas_rpc::ContentRef::for_bytes(b"transcript"),
            ),
            request_commitment: Digest::hash(b"request"),
            environment_commitment: Digest::hash(b"environment"),
            route_commitment: Digest::hash(b"route"),
            contract_commitment: Digest::hash(b"contract"),
        };
        let digest = result.digest(network(), store.context.channel);
        let signed = SignedResult {
            result,
            signature: principal(2).1.sign_digest(digest).unwrap(),
        };
        let change = Change::Result { work, signed };
        store.commit(store.now(), change).await.unwrap();
    }

    #[tokio::test]
    async fn client_discharge_fits_after_all_256_reservations() {
        let fixture = ClientFixture::new().await;
        let mut store = fixture.open(1000).await.unwrap();
        let now = store.now();
        store.advance_nonce(i64::MAX as u64, now).await.unwrap();
        for _ in 0..=MAX_JOBS {
            let mut authorization = fixture.template;
            authorization.proposal_nonce = store.next_nonce().unwrap();
            let work = grant_work_id(network(), &authorization);
            let change = Change::Proposed {
                authorization,
                signature: principal(1).1.sign_digest(work).unwrap(),
                selection: None,
            };
            let count = store.book().jobs().len();
            let result = store.commit(now, change).await;
            if count == MAX_JOBS {
                assert!(matches!(
                    result,
                    Err(NodeStoreError::Grant(GrantError::StateCapacity))
                ));
                assert_eq!(store.next_nonce().unwrap(), authorization.proposal_nonce);
                break;
            }
            result.unwrap();
            store
                .accepted(work, principal(2).1.sign_digest(work).unwrap(), now)
                .await
                .unwrap();
        }
        let initial = store.db.bytes().unwrap();
        let mut peak = initial;
        let works = store.book().jobs().map(|j| j.work_id).collect::<Vec<_>>();
        assert_eq!(works.len(), MAX_JOBS);
        for work in works {
            finish(&mut store, work).await;
            peak = peak.max(store.db.bytes().unwrap());
        }
        eprintln!(
            "256 grant client jobs: DB + WAL {initial} bytes before discharge, peak {peak} bytes"
        );
        assert!(peak < 16 << 20);
        store.close().await;
        let restored = fixture.open(now.0).await.unwrap();
        assert_eq!(restored.state, store.state);
        assert!(
            restored
                .book()
                .jobs()
                .all(|job| job.phase() == JobPhase::Ready)
        );
    }

    /// Fill the book and compare every sampled cold read with the live facts.
    #[tokio::test]
    async fn saturated_client_book_reopens_with_exact_signed_evidence() {
        let fixture = ClientFixture::new().await;
        let (mut seed, mut now, mut full) = (0x9e37_79b9_7f4a_7c15_u64, 1_000, 0);
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut store = fixture.open(now).await.unwrap();
        for _ in 0..1500 {
            let step = next(10);
            let pending = store.book().pending_proposal();
            let provider_sign = |digest| principal(2).1.sign_digest(digest).unwrap();
            match (step, pending) {
                (0..=3, None) => {
                    // Deadlines follow the clock so jobs both accumulate and expire.
                    let mut a = fixture.template;
                    a.proposal_nonce = store.next_nonce().unwrap();
                    a.acceptance_deadline_ms = UnixMillis(now + 1_000);
                    a.terminal_deadline_ms = UnixMillis(now + 2_000);
                    a.delivery_deadline_ms = UnixMillis(now + 2_000 + next(300_000));
                    let work = grant_work_id(network(), &a);
                    let signature = principal(1).1.sign_digest(work).unwrap();
                    let change = Change::Proposed {
                        selection: None,
                        authorization: a,
                        signature,
                    };
                    let at_capacity = store.book().jobs().len() == MAX_JOBS;
                    store.commit(UnixMillis(now), change).await.unwrap();
                    if at_capacity {
                        assert!(store.book().job_by_id(work).is_some());
                        assert!(store.book().jobs().len() <= MAX_JOBS);
                        full += 1;
                    }
                }
                (0..=3, Some(work)) => {
                    let signature = provider_sign(work);
                    store
                        .accepted(work, signature, UnixMillis(now))
                        .await
                        .unwrap();
                }
                (4, Some(work)) if next(2) == 0 => {
                    store.refused(work, UnixMillis(now)).await.unwrap()
                }
                (4, Some(work)) => store.resume(work, UnixMillis(now)).await.unwrap(),
                (5 | 6, _) if store.book().jobs().any(|j| j.phase() == JobPhase::Accepted) => {
                    let accepted = store
                        .book()
                        .jobs()
                        .filter(|j| j.phase() == JobPhase::Accepted)
                        .map(|j| j.work_id)
                        .collect::<Vec<_>>();
                    let work = accepted[next(accepted.len() as u64) as usize];
                    finish(&mut store, work).await;
                }
                (7, _) => {
                    now += next(1_000);
                    store.tick(UnixMillis(now)).await.unwrap();
                }
                _ => {}
            }
            if step == 8 || next(16) == 0 {
                let live = store.state.clone();
                store.close().await;
                drop(store);
                store = fixture.open(now).await.unwrap();
                assert_eq!(store.state, live);
            }
        }
        assert!(full > 0, "never reached MAX_JOBS");
    }

    /// A provider's high-water mark survives two cold opens, never moves backwards, never leaves no next nonce, and
    /// never replaces an unanswered proposal.
    #[tokio::test]
    async fn an_advanced_nonce_is_durable_and_only_moves_forward() {
        let fixture = ClientFixture::new().await;
        let mut store = fixture.open(1_000).await.unwrap();
        assert_eq!(store.next_nonce().unwrap(), 1);
        store.advance_nonce(7, UnixMillis(1_000)).await.unwrap();
        assert_eq!(store.next_nonce().unwrap(), 8);
        // Nonces 1..=7 were never this channel's jobs.
        assert_eq!(store.book().jobs().len(), 0);
        for _ in 0..2 {
            store.close().await;
            drop(store);
            store = fixture.open(1_000).await.unwrap();
            assert_eq!(store.next_nonce().unwrap(), 8);
        }
        // Repeating the mark changes nothing; a lower one is refused.
        store.advance_nonce(7, UnixMillis(1_000)).await.unwrap();
        assert!(matches!(
            store.advance_nonce(3, UnixMillis(1_000)).await,
            Err(NodeStoreError::Malformed)
        ));
        assert!(matches!(
            store.advance_nonce(u64::MAX, UnixMillis(1_000)).await,
            Err(NodeStoreError::Grant(GrantError::StateCapacity))
        ));
        assert_eq!(store.next_nonce().unwrap(), 8);

        let mut a = fixture.template;
        a.proposal_nonce = 8;
        a.acceptance_deadline_ms = UnixMillis(2_000);
        a.terminal_deadline_ms = UnixMillis(3_000);
        a.delivery_deadline_ms = UnixMillis(4_000);
        let signature = principal(1)
            .1
            .sign_digest(grant_work_id(network(), &a))
            .unwrap();
        store
            .commit(
                UnixMillis(1_000),
                Change::Proposed {
                    selection: None,
                    authorization: a,
                    signature,
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            store.advance_nonce(9, UnixMillis(1_000)).await,
            Err(NodeStoreError::Channel(
                hellas_channel::work_store::ChannelStateError::Conflict { .. }
            ))
        ));
        assert_eq!(store.book().proposal_nonce_high_water(()), 8);

        let authorization = a.encode();
        let retained = || {
            hellas_channel::test_support::all_files(&fixture.location)
                .into_iter()
                .any(|file| {
                    std::fs::read(file)
                        .unwrap()
                        .windows(authorization.len())
                        .any(|w| w == authorization)
                })
        };
        store.close().await;
        assert!(retained());
        store = fixture.open(1_000).await.unwrap();
        store
            .refused(grant_work_id(network(), &a), UnixMillis(1_000))
            .await
            .unwrap();
        store.tick(UnixMillis(4_001)).await.unwrap();
        store.close().await;
        // No pruned bytes in the database or WAL. The nonce survives independently.
        assert!(!retained());
        store = fixture.open(4_001).await.unwrap();
        assert_eq!(store.book().jobs().len(), 0);
        assert_eq!(store.next_nonce().unwrap(), 9);
        sqlx::query_file!("queries/client_test_drop_book.sql")
            .execute(store.db.connection().unwrap())
            .await
            .unwrap();
        store.close().await;
        let reopen = || fixture.open(4_001);
        assert!(matches!(reopen().await, Err(NodeStoreError::Malformed)));
        let path = Database::path(&fixture.location, Owner::Client);
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            reopen().await,
            Err(NodeStoreError::Storage(StorageError::Missing { .. }))
        ));
        assert!(!path.exists());
    }
}

//! One proposal writer per grant channel. Bodies are never stored; an
//! uncertain acceptance survives restart and cannot be replaced by a new nonce.
mod rows;
#[cfg(feature = "test-support")]
#[allow(clippy::unwrap_used)]
pub(super) mod test_support;

use super::{GrantChannelState, NodeStoreError, SignedResult};
use crate::model::grant::{
    ChannelClient, ChannelId, GrantJobAuthorizationV1, grant_work_id,
    records::{GrantError, SignedOffer, grant_producer},
};
use hellas_auth::authority::UnixMillis;
use hellas_auth::{Digest, ProducerSigningKey, PublicKey, Signature};
use hellas_channel::job::WorkContext;
use hellas_channel::model::work::WorkResultOutcome;
use hellas_channel::work_store::channel::funding::GrantFunding;
use hellas_channel::work_store::{ChannelStateError, JobBook, JobPhase, JobStage, JobState, Role};
use hellas_private::FileLock;
use hellas_rpc::protocol::invocation::fetch::FetchSelection;
use hellas_rpc::protocol::invocation::{
    AdmissionFacts, InvocationPolicy, PreparedInvocation, VerifiedOutput, output::StreamVerifier,
};
use hellas_storage::{Transaction as _, home::HomeDatabase};

const MAX_JOBS: usize = 256;

pub struct GrantClientStore {
    database: HomeDatabase,
    /// Nobody else proposes on this channel while this store lives.
    _lease: FileLock,
    context: WorkContext,
    channel: GrantChannelState,
    state: ClientState,
    /// What the database holds is not known: nothing was read yet, or a write
    /// failed or was cancelled before it reported its outcome.
    unsettled: bool,
}
#[derive(Clone, Debug, Default, PartialEq)]
struct ClientState {
    book: JobBook<GrantFunding>,
    now: UnixMillis,
}
/// How far one job got, as far as this home knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantWorkStatus {
    /// Proposed, with no answer recorded.
    Pending,
    Refused,
    Accepted,
    Completed(WorkResultOutcome),
}
impl GrantWorkStatus {
    /// `None` when `book` has no record of `work`.
    pub fn of(book: &JobBook<GrantFunding>, work: Digest) -> Option<Self> {
        let job = book.job_by_id(work)?;
        Some(match (job.result(), job.phase()) {
            (Some((result, _)), _) => Self::Completed(result.outcome),
            (None, JobPhase::HalfSigned) if book.pending_proposal() == Some(work) => Self::Pending,
            (None, JobPhase::HalfSigned) => Self::Refused,
            (None, _) => Self::Accepted,
        })
    }
}
/// The co-signed job against which a live stream must finish.
pub struct AcceptedGrant {
    context: WorkContext,
    work: Digest,
    input: PreparedInvocation,
    policy: InvocationPolicy,
    facts: AdmissionFacts,
    acceptance: Signature,
}

pub struct CheckedGrant(SignedResult);

impl AcceptedGrant {
    pub fn acceptance(&self) -> Signature {
        self.acceptance
    }
    pub fn facts(&self) -> AdmissionFacts {
        self.facts
    }

    pub fn stream(
        &self,
    ) -> Result<StreamVerifier, hellas_rpc::protocol::value::CanonicalDecodeError> {
        StreamVerifier::admitted(
            &self.input.request,
            PublicKey::Secp256k1(self.context.provider.to_bytes()),
            self.facts,
        )
    }

    pub fn finish(
        self,
        stream: StreamVerifier,
        signed: SignedResult,
    ) -> Result<(CheckedGrant, VerifiedOutput, InvocationPolicy), NodeStoreError> {
        let verified = stream
            .finish_admitted(&self.input, &self.policy, self.facts)
            .map_err(hellas_channel::model::work::PaidWorkError::from)?;
        if hellas_channel::job::terminal_result(self.work, &self.input, self.facts, &verified)?
            != signed.result
        {
            return Err(GrantError::OutOfScope.into());
        }
        verify(
            self.context.provider,
            signed.signature,
            signed
                .result
                .digest(self.context.network, self.context.channel),
        )?;
        Ok((CheckedGrant(signed), verified, self.policy))
    }
}

impl GrantClientStore {
    /// Read one job without claiming the channel or changing its clock.
    pub async fn inspect_work(
        database: &HomeDatabase,
        channel: ChannelId,
        work: Digest,
    ) -> Result<Option<GrantWorkStatus>, NodeStoreError> {
        let Some(mut db) = database.read().await? else {
            return Ok(None);
        };
        let state = rows::load(&mut db, channel).await?;
        Ok(GrantWorkStatus::of(&state.book, work))
    }
    /// The channel's node key, which this client's credential is bound to,
    /// signs every proposal on behalf of the channel's principal.
    pub async fn open(
        database: &HomeDatabase,
        offer: &SignedOffer,
        client: ChannelClient,
        now: UnixMillis,
    ) -> Result<Self, NodeStoreError> {
        let offer = offer.offer();
        let channel = GrantChannelState {
            id: offer.channel(client),
            grant: offer.grant.id,
            generation: offer.generation,
            client,
        };
        let context = WorkContext {
            network: offer.network,
            channel: channel.id.0,
            client: client.signer(),
            provider: grant_producer(&offer.provider)?,
        };
        let mut store = Self {
            database: database.clone(),
            _lease: database.lease(&format!("grant-{}", hex::encode(channel.id.0.as_bytes())))?,
            context,
            channel,
            state: ClientState::default(),
            unsettled: true,
        };
        store.tick(now).await?;
        Ok(store)
    }

    /// Learn what the database holds if a write left that unknown.
    async fn settle(&mut self) -> Result<(), NodeStoreError> {
        if self.unsettled {
            // A write transaction waits for a commit still in flight, from
            // this owner or the one before it. A snapshot could miss it.
            let mut tx = self.database.write().await?;
            self.state = rows::load(tx.connection(), self.channel.id).await?;
            tx.rollback().await?;
            self.unsettled = false;
        }
        Ok(())
    }
    pub fn channel(&self) -> &GrantChannelState {
        &self.channel
    }
    /// The jobs as the database holds them, even after a cancelled write.
    pub async fn book(&mut self) -> Result<&JobBook<GrantFunding>, NodeStoreError> {
        self.settle().await?;
        Ok(&self.state.book)
    }
    /// The latest provider time seen. It may lag a cancelled write, never lead.
    pub fn now(&self) -> UnixMillis {
        self.state.now
    }
    pub async fn next_nonce(&mut self) -> Result<u64, NodeStoreError> {
        let book = self.book().await?;
        if book.pending_proposal().is_some() {
            return Err(ChannelStateError::Conflict {
                what: "unanswered proposal",
            }
            .into());
        }
        book.proposal_nonce_high_water(())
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
        self.commit(now, |state| {
            if state.book.pending_proposal().is_some() {
                return Err(ChannelStateError::Conflict {
                    what: "unanswered proposal",
                }
                .into());
            }
            if high_water < state.book.proposal_nonce_high_water(()) {
                return Err(NodeStoreError::Malformed);
            }
            if high_water == u64::MAX {
                return Err(GrantError::StateCapacity.into());
            }
            state.book.proposal_nonces.insert((), high_water);
            Ok(())
        })
        .await
    }
    /// Validates the current private Offer and the exact input before the
    /// signature becomes durable. An unanswered proposal is looked up, never
    /// proposed again.
    pub async fn propose(
        &mut self,
        offer: &SignedOffer,
        authorization: GrantJobAuthorizationV1,
        input: &PreparedInvocation,
        signer: &ProducerSigningKey,
        now: UnixMillis,
        proposed: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Signature, NodeStoreError> {
        self.settle().await?;
        let now = now.max(self.now());
        let verified = SignedOffer::decode(&offer.encode()?, now)?;
        let offer = verified.offer();
        let a = &authorization;
        if offer.channel(self.channel.client) != self.channel.id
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
        if a.proposal_nonce != self.next_nonce().await?
            || a.channel_id != self.channel.id
            || a.acceptance_deadline_ms >= a.terminal_deadline_ms
            || a.terminal_deadline_ms >= a.delivery_deadline_ms
            || a.delivery_deadline_ms.0 - a.terminal_deadline_ms.0 > 300_000
        {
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
        let work = grant_work_id(self.context.network, a);
        let signature = signer
            .sign_digest(work)
            .map_err(|_| GrantError::Signature)?;
        if let Some(proposed) = proposed {
            proposed.store(true, std::sync::atomic::Ordering::Release);
        }
        self.record_proposal(work, facts.fetch(), authorization, signature, now)
            .await?;
        Ok(signature)
    }
    async fn record_proposal(
        &mut self,
        work_id: Digest,
        selection: Option<FetchSelection>,
        authorization: GrantJobAuthorizationV1,
        client_signature: Signature,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(now, |state| {
            if state.book.jobs.len() >= MAX_JOBS {
                state.forget(|job| {
                    matches!(
                        job.phase(),
                        JobPhase::HalfSigned | JobPhase::Ready | JobPhase::Verified
                    )
                });
            }
            state.book.propose(
                JobState::proposed(authorization, work_id, selection, client_signature),
                Role::Client,
            )?;
            Ok(())
        })
        .await
    }
    /// Call only for a decoded, authenticated refusal. A timeout or transport
    /// error is not a refusal and must leave the pending proposal intact. A
    /// lookup's refusal is conclusive only when the lookup starts after the
    /// signed acceptance deadline.
    pub async fn refused(&mut self, work: Digest, now: UnixMillis) -> Result<(), NodeStoreError> {
        self.commit(now, |state| {
            state.book.proposal_exchange(work, false)?;
            Ok(())
        })
        .await
    }
    pub async fn accepted(
        &mut self,
        work: Digest,
        signature: Signature,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        verify(self.context.provider, signature, work)?;
        self.commit(now, |state| {
            state.book.accept(work, signature)?;
            Ok(())
        })
        .await
    }
    /// Recover the admitted product from the buyer's co-signed proposal.
    pub async fn accepted_job(
        &mut self,
        work: Digest,
        policy: InvocationPolicy,
        input: PreparedInvocation,
    ) -> Result<AcceptedGrant, NodeStoreError> {
        let job = self
            .book()
            .await?
            .job_by_id(work)
            .ok_or(GrantError::Unauthorized)?;
        let acceptance = job.provider_signature().ok_or(GrantError::Unauthorized)?;
        let (a, selection) = (*job.authorization(), job.selection);
        let context = self.context;
        let facts = if let Some(selection) = selection {
            if hellas_channel::job::policy_digest(context.network, context.channel, &policy)?
                != a.work_policy_digest
                || hellas_channel::job::bound_prepared_input_digest(
                    context.network,
                    context.channel,
                    &input,
                )? != a.prepared_input_digest
            {
                return Err(GrantError::OutOfScope.into());
            }
            policy
                .accepted_fetch(&input, selection)
                .map_err(hellas_channel::model::work::PaidWorkError::from)?
        } else {
            hellas_channel::job::check_input(&context, &(&a).into(), &policy, &input)?
        };
        Ok(AcceptedGrant {
            context,
            work,
            policy,
            input,
            facts,
            acceptance,
        })
    }

    /// Persist only the signed decision. The buyer keeps the output.
    pub async fn complete(
        &mut self,
        checked: CheckedGrant,
        now: UnixMillis,
    ) -> Result<SignedResult, NodeStoreError> {
        let SignedResult { result, signature } = checked.0;
        self.commit(now, |state| {
            match state
                .book
                .job_by_id(result.work_id)
                .and_then(|j| j.result())
            {
                Some(known) if *known == (result, signature) => {}
                Some(_) => return Err(GrantError::Signature.into()),
                None => {
                    state
                        .book
                        .record_result(result, signature, bytes::Bytes::new())?;
                }
            }
            Ok(())
        })
        .await?;
        Ok(checked.0)
    }
    pub async fn tick(&mut self, now: UnixMillis) -> Result<(), NodeStoreError> {
        self.commit(now, |_| Ok(())).await
    }
    /// Only after the provider confirms cancellation. The nonce stays spent.
    pub async fn cancelled(&mut self, work: Digest) -> Result<(), NodeStoreError> {
        self.commit(self.now(), |state| {
            state.forget(|job| job.work_id == work && job.phase() == JobPhase::Accepted);
            Ok(())
        })
        .await
    }

    /// Take one step and save it before the caller may act on it.
    async fn commit(
        &mut self,
        now: UnixMillis,
        step: impl FnOnce(&mut ClientState) -> Result<(), NodeStoreError>,
    ) -> Result<(), NodeStoreError> {
        self.settle().await?;
        let mut next = self.state.clone();
        next.now = next.now.max(now);
        step(&mut next)?;
        let now = next.now;
        next.forget(|job| job.authorization.delivery_deadline_ms < now);
        if next.book.jobs.len() > MAX_JOBS {
            return Err(GrantError::StateCapacity.into());
        }
        if next == self.state {
            return Ok(());
        }
        self.unsettled = true;
        let mut tx = self.database.write().await?;
        rows::save(tx.connection(), self.channel.id, &self.state, &next).await?;
        tx.commit().await?;
        #[cfg(feature = "test-support")]
        test_support::after_commit(self.database.home(), &next.book).await;
        self.state = next;
        self.unsettled = false;
        Ok(())
    }
}
impl ClientState {
    /// Drop the jobs that are `done`, but never an unanswered proposal.
    fn forget(&mut self, done: impl Fn(&JobState<GrantFunding>) -> bool) {
        let pending = self.book.pending_proposal();
        self.book
            .jobs
            .retain(|id, job| Some(*id) == pending || !done(job));
    }
}

fn verify(
    key: hellas_kernel::Key,
    signature: Signature,
    digest: Digest,
) -> Result<(), NodeStoreError> {
    hellas_auth::signature::verify_digest_signature(
        &PublicKey::Secp256k1(key.to_bytes()),
        &signature,
        digest,
    )
    .map_err(|_| GrantError::Signature.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{channel_client, network, principal, proposal, setup};
    use hellas_private::StoreLocation;
    use hellas_storage::home::DatabaseError;

    struct Fixture {
        _root: tempfile::TempDir,
        database: HomeDatabase,
        offer: SignedOffer,
        terms: GrantJobAuthorizationV1,
        input: PreparedInvocation,
    }
    impl Fixture {
        async fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let (provider, _) = setup(&root.path().join("provider")).await;
            let (terms, _, input) = proposal(&provider, 1);
            let granted = provider.state().granted(terms.grant_id).unwrap();
            Self {
                database: HomeDatabase::at(&StoreLocation::for_test(&root.path().join("client"))),
                offer: provider
                    .offer(granted, &principal(2).1, vec![], UnixMillis(1_000))
                    .unwrap(),
                terms,
                input,
                _root: root,
            }
        }
        async fn open(&self, now: u64) -> Result<GrantClientStore, NodeStoreError> {
            GrantClientStore::open(
                &self.database,
                &self.offer,
                channel_client(principal(1).0),
                UnixMillis(now),
            )
            .await
        }
        /// Propose the next job, open for a second and deliverable for `delivery` ms after two.
        async fn propose(&self, store: &mut GrantClientStore, now: u64, delivery: u64) -> Digest {
            let terms = GrantJobAuthorizationV1 {
                proposal_nonce: store.next_nonce().await.unwrap(),
                acceptance_deadline_ms: UnixMillis(now + 1_000),
                terminal_deadline_ms: UnixMillis(now + 2_000),
                delivery_deadline_ms: UnixMillis(now + 2_000 + delivery),
                ..self.terms
            };
            let work = grant_work_id(network(), &terms);
            let signature = principal(1).1.sign_digest(work).unwrap();
            store
                .record_proposal(work, None, terms, signature, UnixMillis(now))
                .await
                .unwrap();
            work
        }
    }

    /// Reopening after any mix of steps finds the state they left, and a full
    /// book still takes new jobs.
    #[tokio::test]
    async fn reopening_finds_the_state_every_step_left() {
        use hellas_rpc::output::{AdaptorEvent, HttpFraming, HttpResponseEvent, OutputEvent};
        let fixture = Fixture::new().await;
        let head = hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(
            AdaptorEvent::Http(HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status: 200,
                headers: vec![],
            }),
        ))
        .unwrap();
        let end = hellas_rpc::fetch::encode_http_terminal(HttpFraming::Length).unwrap();
        let signed = hellas_rpc::protocol::invocation::fetch::output(&[head], &end)
            .unwrap()
            .sign(&fixture.input.request, &principal(2).1, 1024)
            .unwrap();
        let policy =
            InvocationPolicy::from_canonical_bytes(fixture.input.application_policy.as_bytes())
                .unwrap();
        let facts = policy
            .admit(&fixture.input, &principal(1).1.public_key())
            .unwrap();
        let (verified, events) = signed.check(&fixture.input, &policy, facts).unwrap();
        let (mut seed, mut now, mut full) = (0x9e37_79b9_7f4a_7c15_u64, 1_000, 0);
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let provider_sign = |digest| principal(2).1.sign_digest(digest).unwrap();
        let mut store = fixture.open(now).await.unwrap();
        for _ in 0..1500 {
            let pending = store.state.book.pending_proposal();
            match (next(9), pending) {
                (0..=3, None) => {
                    let at_capacity = store.state.book.jobs().len() == MAX_JOBS;
                    // Deliveries outlast each other, so jobs both pile up and expire.
                    let work = fixture
                        .propose(&mut store, now, 1 + next(300_000 - 1))
                        .await;
                    assert!(store.state.book.job_by_id(work).is_some());
                    full += usize::from(at_capacity);
                }
                (0..=3, Some(work)) => store
                    .accepted(work, provider_sign(work), UnixMillis(now))
                    .await
                    .unwrap(),
                (4, Some(work)) => store.refused(work, UnixMillis(now)).await.unwrap(),
                (5 | 6, _) => {
                    let accepted = store
                        .state
                        .book
                        .jobs()
                        .filter(|j| j.phase() == JobPhase::Accepted)
                        .map(|j| j.work_id)
                        .collect::<Vec<_>>();
                    if accepted.is_empty() {
                        continue;
                    }
                    let work = accepted[next(accepted.len() as u64) as usize];
                    let job = store
                        .accepted_job(work, policy.clone(), fixture.input.clone())
                        .await
                        .unwrap();
                    let result = hellas_channel::job::terminal_result(
                        work,
                        &fixture.input,
                        job.facts(),
                        &verified,
                    )
                    .unwrap();
                    let signature =
                        provider_sign(result.digest(network(), fixture.terms.channel_id.0));
                    let mut stream = job.stream().unwrap();
                    for event in &events {
                        stream.push(event.clone()).unwrap();
                    }
                    let (checked, _, _) = job
                        .finish(stream, SignedResult { result, signature })
                        .unwrap();
                    store.complete(checked, UnixMillis(now)).await.unwrap();
                }
                (7, _) => {
                    now += next(1_000);
                    store.tick(UnixMillis(now)).await.unwrap();
                }
                _ => {
                    let live = store.state.clone();
                    drop(store);
                    // The clock is saved too: an earlier time cannot turn it back.
                    store = fixture.open(0).await.unwrap();
                    assert_eq!(store.state, live);
                }
            }
            assert!(store.state.book.jobs().len() <= MAX_JOBS);
        }
        assert!(full > 0, "never reached MAX_JOBS");
    }

    /// A provider's high-water mark survives reopening, never moves backwards,
    /// never leaves no next nonce, and never replaces an unanswered proposal.
    #[tokio::test]
    async fn an_advanced_nonce_is_durable_and_only_moves_forward() {
        let fixture = Fixture::new().await;
        let now = UnixMillis(1_000);
        let mut store = fixture.open(now.0).await.unwrap();
        assert_eq!(store.next_nonce().await.unwrap(), 1);
        store.advance_nonce(7, now).await.unwrap();
        drop(store);
        let mut store = fixture.open(now.0).await.unwrap();
        assert_eq!(store.next_nonce().await.unwrap(), 8);
        // Nonces 1..=7 were never this channel's jobs.
        assert_eq!(store.state.book.jobs().len(), 0);
        // Repeating the mark changes nothing; a lower one is refused.
        store.advance_nonce(7, now).await.unwrap();
        assert!(matches!(
            store.advance_nonce(3, now).await,
            Err(NodeStoreError::Malformed)
        ));
        assert!(matches!(
            store.advance_nonce(u64::MAX, now).await,
            Err(NodeStoreError::Grant(GrantError::StateCapacity))
        ));
        fixture.propose(&mut store, now.0, 1_000).await;
        assert!(matches!(
            store.advance_nonce(9, now).await,
            Err(NodeStoreError::Channel(ChannelStateError::Conflict { .. }))
        ));
        assert_eq!(store.state.book.proposal_nonce_high_water(()), 8);
    }

    /// Two processes must not both sign for a channel. Looking is always fine.
    #[tokio::test]
    async fn a_channel_has_one_proposer_and_any_number_of_readers() {
        let fixture = Fixture::new().await;
        let mut store = fixture.open(1_000).await.unwrap();
        let work = fixture.propose(&mut store, 1_000, 1_000).await;
        assert!(matches!(
            fixture.open(1_000).await,
            Err(NodeStoreError::Database(DatabaseError::Locked { .. }))
        ));
        let seen =
            GrantClientStore::inspect_work(&fixture.database, fixture.terms.channel_id, work);
        assert_eq!(seen.await.unwrap(), Some(GrantWorkStatus::Pending));
    }
}

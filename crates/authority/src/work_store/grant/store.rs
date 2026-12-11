//! Node authority and Work accounting share one durable writer. Every exported
//! acceptance is backed by one committed frame covering its entire budget path;
//! power mode also flushes that commit before export.
use super::checkpoint::CheckpointBound;
use super::state::{Change, Frame, JOURNAL_NAMESPACE, Snapshot, State};
use super::{
    ChannelId, GrantId, GrantJobAuthorizationV1, GrantOutcome, NodeStoreError, Serialize,
    SignedResult, ledger,
};
use crate::model::grant::records::GrantPolicy;
use crate::model::grant::records::grant_producer;
use crate::model::grant::standing::{CounterAllowance, NodeAllowance, Standing, StandingLocator};
use crate::model::grant::{
    budget::{BudgetNode, Charge, Meter, UsageObservation, Window},
    grant_work_id,
    records::{GrantError, Offer, SignedOffer},
};
use hellas_admission::Revision;
use hellas_auth::authority::UnixMillis;
use hellas_auth::{Digest, ProducerSigningKey, PublicKey, Signature};
use hellas_channel::job::WorkContext;
use hellas_channel::work_store::journal::{Journal, JournalId, JournalKind, MAX_RECORD_BYTES};
use hellas_channel::work_store::{Applied, JobPhase};
use hellas_kernel::NetworkId;
use hellas_private::StoreLocation;
use hellas_rpc::ProviderEnrollmentBundle;
use hellas_rpc::protocol::invocation::PreparedInvocation;
use hellas_rpc::protocol::value::{decode_canonical_bounded, encode_bounded};
use std::path::Path;
mod bootstrap;
pub use bootstrap::{OwnerApproval, PreparedBootstrap, StartupLock};
#[cfg(test)]
mod tests;

// Includes a maximum-depth dispatch audit record and terminal/accounting
// growth: every budget ancestor's calendar counters may grow to nine-byte
// CBOR integers.
pub(super) const TERMINAL_HEADROOM: usize = 2736
    + crate::model::grant::budget::MAX_BUDGET_PATH_LEN
        * Meter::ALL.len()
        * Window::CALENDAR.len()
        * 2
        * 8;
pub(crate) const MAX_OPEN_JOBS: usize = ledger::MAX_CONCURRENT as usize;
// Every admitted job can still require Dispatch + Terminal, plus the frame
// crossing the soft boundary. These metadata records fit the common byte tail.
const DUTY_FRAMES: u64 = 2 * MAX_OPEN_JOBS as u64 + 1;
/// Both profiles deliberately keep bodies outside this store.
pub struct NodeStore {
    clock: super::clock::ClockBound,
    journal: Journal,
    _identity_lock: Option<bootstrap::IdentityLock>,
    pub(super) state: State,
    /// Covers the encoded checkpoint of `state` plus its clock headroom.
    checkpoint_bound: CheckpointBound,
    pub(super) executions: std::collections::BTreeMap<Digest, super::execution::ActiveExecution>,
    pub(super) deliveries: Vec<(
        hellas_auth::authority::PrincipalId,
        super::delivery::DeliveryEntry,
    )>,
}
impl NodeStore {
    /// Release the database before returning identity ownership to another opener.
    pub async fn close(&mut self) {
        self.journal.close().await;
        self._identity_lock.take();
    }

    /// Read a replayed snapshot without retaining database ownership.
    pub async fn into_state(mut self) -> State {
        self.close().await;
        self.state
    }

    pub async fn open(
        directory: &StoreLocation,
        network: NetworkId,
        provider: Option<ProviderEnrollmentBundle>,
        now: UnixMillis,
    ) -> Result<Self, NodeStoreError> {
        let mut store = Self::open_initialized(directory, network).await?;
        if provider
            .as_ref()
            .is_some_and(|expected| store.state.provider.as_ref() != Some(expected))
        {
            store.close().await;
            return Err(GrantError::Audience.into());
        }
        let now = now.max(store.state.now());
        // Never rerun after opening. This also makes reopening idempotent if a
        // process crashed while recording recovery itself.
        let pending: Vec<_> = store
            .state
            .channels
            .iter()
            .flat_map(|(id, c)| {
                c.book
                    .jobs()
                    .map(|j| (ChannelId(*id), j.work_id(), j.phase()))
            })
            .collect();
        for (channel, work, phase) in pending {
            let (outcome, usage, fault) = if phase == JobPhase::Accepted {
                (GrantOutcome::Released, None, false)
            } else {
                let admission = store
                    .state
                    .admission(channel, work)
                    .ok_or(NodeStoreError::Malformed)?;
                (
                    GrantOutcome::Indeterminate,
                    admission.recovery_charge(),
                    admission.reserved.get(Meter::InputTokens) > 0,
                )
            };
            store
                .commit(
                    now,
                    Change::Terminal {
                        channel,
                        work,
                        outcome,
                        result: None,
                        usage,
                        fault,
                    },
                    false,
                )
                .await?;
        }
        store.tick(now).await?;
        Ok(store)
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    pub(crate) fn time(&self, now: UnixMillis) -> Result<UnixMillis, NodeStoreError> {
        let now = now.max(self.state.now());
        self.clock.check(now)?;
        Ok(now)
    }
    pub(crate) fn check_authority(&self) -> Result<(), NodeStoreError> {
        self.journal.check_authority()?;
        Ok(())
    }
    pub(crate) async fn administer_authority(
        &mut self,
        caller: &hellas_auth::authority::AuthenticatedCaller,
        command: hellas_auth::authority::AdministrationCommand,
        now: UnixMillis,
    ) -> Result<hellas_auth::authority::AdministrationRecord, NodeStoreError> {
        self.check_authority()?;
        let record = self
            .state
            .authority
            .record_administration(caller, command, now)?;
        self.commit(now, Change::Authority(record.clone()), true)
            .await?;
        Ok(record)
    }
    /// Authenticated discovery accepts an existing stale generation without
    /// mutating grant terms, channel identity, allowance or nonce high-water.
    pub(crate) fn standing(
        &self,
        locator: StandingLocator,
        signer: &ProducerSigningKey,
        addresses: Vec<String>,
        now: UnixMillis,
    ) -> Result<Standing, NodeStoreError> {
        if locator.provider != self.state.provider()?.content_id()
            || self
                .state
                .generation(locator.grant)
                .is_none_or(|g| locator.generation > g)
        {
            return Err(GrantError::Unauthorized.into());
        }
        let now = self.time(now)?;
        let offer = self.offer(locator.grant, signer, addresses, now)?;
        let nodes = self.allowances(locator.grant, false, now)?;
        Ok(Standing { offer, now, nodes })
    }
    /// Private projection for authenticated standing or checked Work administration.
    pub(crate) fn offer(
        &self,
        grant: GrantId,
        signer: &ProducerSigningKey,
        addresses: Vec<String>,
        now: UnixMillis,
    ) -> Result<SignedOffer, NodeStoreError> {
        let def = self.state.grant(grant).ok_or(GrantError::Unauthorized)?;
        let generation = self
            .state
            .generation(grant)
            .ok_or(GrantError::Unauthorized)?;
        let offer = SignedOffer::sign(
            Offer {
                network: self.state.network,
                provider: self.state.provider()?.clone(),
                grant: def.clone(),
                generation,
                sequence: def.revision.0,
                valid_until: UnixMillis(now.max(self.state.now()).0.saturating_add(300_000)),
                addresses,
            },
            signer,
        )?;
        Ok(offer)
    }
    pub(crate) fn allowances(
        &self,
        grant: GrantId,
        include_ancestors: bool,
        now: UnixMillis,
    ) -> Result<Vec<NodeAllowance>, NodeStoreError> {
        let def = self.state.grant(grant).ok_or(GrantError::Unauthorized)?;
        let visible = if include_ancestors {
            ledger::path(self.state.ledger(), def.budget)?
        } else {
            vec![def.budget]
        };
        visible
            .into_iter()
            .map(|id| self.allowance(id, now))
            .collect()
    }
    pub(crate) fn allowance(
        &self,
        id: BudgetNode,
        now: UnixMillis,
    ) -> Result<NodeAllowance, NodeStoreError> {
        let now = now.max(self.state.now());
        let book = self.state.ledger();
        let node = book
            .node(id.key())
            .ok_or(ledger::LedgerError::UnknownNode)?;
        let ancestors = ledger::path(book, id)?;
        // Charged recovery occupancy holds capacity until its terminal deadline.
        let active = |id: BudgetNode| {
            book.reserved(id.key(), Meter::Requests)
                + book.occupied(id.key(), Meter::Requests, now.0)
        };
        let mut concurrent_remaining = ledger::concurrent(node.spec());
        for ancestor in &ancestors {
            let capacity = book
                .node(ancestor.key())
                .ok_or(ledger::LedgerError::UnknownNode)?
                .spec();
            concurrent_remaining = concurrent_remaining.min(
                u64::from(ledger::concurrent(capacity)).saturating_sub(active(*ancestor)) as u16,
            );
        }
        let mut counters = Vec::with_capacity(Meter::ALL.len() * Window::CALENDAR.len());
        for meter in Meter::ALL {
            for window in Window::CALENDAR {
                let counter = node.counter_at(meter, window, now.0);
                let limit = ledger::limits(node.spec())
                    .iter()
                    .find(|l| l.meter == meter && l.window == window)
                    .map(|l| l.amount);
                let remaining = ancestors
                    .iter()
                    .filter_map(|id| {
                        let limit = *ledger::limits(book.node(id.key())?.spec())
                            .iter()
                            .find(|l| l.meter == meter && l.window == window)?;
                        ledger::remaining(book, *id, limit, now)
                    })
                    .min();
                counters.push(CounterAllowance {
                    meter,
                    window,
                    window_id: counter.window_id,
                    used: counter.used,
                    reserved: book.reserved(id.key(), meter),
                    limit,
                    remaining,
                });
            }
        }
        Ok(NodeAllowance {
            node: id,
            concurrent_limit: ledger::concurrent(node.spec()),
            active: active(id) as u16,
            concurrent_remaining,
            counters,
        })
    }
    pub(crate) async fn tick(&mut self, now: UnixMillis) -> Result<(), NodeStoreError> {
        if now > self.state.now() {
            // Startup and admission clock writes must not spend the emergency
            // tail reserved for dispatch and terminal obligations.
            self.commit(now, Change::Clock, true).await?;
        }
        Ok(())
    }
    /// Verifies the signed request and exact current policy before committing
    /// Accepted plus ancestor reserves. Duplicate retries return the original
    /// signature without extending deadlines or reserving again.
    pub(crate) async fn accept(
        &mut self,
        application: (&hellas_auth::authority::AuthenticatedCaller, GrantId),
        a: GrantJobAuthorizationV1,
        client_signature: Signature,
        input: &PreparedInvocation,
        signer: &ProducerSigningKey,
        now: UnixMillis,
    ) -> Result<Signature, NodeStoreError> {
        let now = now.max(self.state.now());
        self.check_authority()?;
        let execution = super::ExecutionRecord::capture(&self.state, application, a.grant_id, now)?;
        if signer.public_key()
            != PublicKey::Secp256k1(grant_producer(self.state.provider()?)?.to_bytes())
        {
            return Err(GrantError::Signature.into());
        }
        let client = crate::model::grant::ChannelClient::recorded(execution.caller())?;
        if let Some(signature) = self
            .precheck_acceptance(&a, client, &client_signature, now)
            .await?
        {
            return Ok(signature);
        }
        let id = grant_work_id(self.state.network(), &a);
        let context = WorkContext {
            network: self.state.network(),
            channel: a.channel_id.0,
            client: client.signer(),
            provider: grant_producer(self.state.provider()?)?,
        };
        let policy = self.state.policy_for(&a)?;
        hellas_channel::job::check_input(&context, &(&a).into(), &policy.invocation_policy, input)?;
        let charge = resource_charge(policy, input)?;
        let request_bytes = metered_request_bytes(policy, input, charge)?;
        let charge = policy
            .pricing
            .reserve(charge)
            .map_err(|_| GrantError::Limits)?;
        let provider_signature = signer.sign_digest(id).map_err(|_| GrantError::Signature)?;
        self.commit(
            now,
            Change::Accepted {
                authorization: a,
                client_signature,
                provider_signature,
                charge,
                request_bytes,
                execution,
            },
            true,
        )
        .await?;
        Ok(provider_signature)
    }
    /// Verify ownership without requiring the proposal's terms to remain current.
    pub(crate) fn authenticate_proposal(
        &self,
        a: &GrantJobAuthorizationV1,
        client: crate::model::grant::ChannelClient,
        client_signature: &Signature,
    ) -> Result<Digest, NodeStoreError> {
        let id = grant_work_id(self.state.network(), a);
        self.state.check_channel(a, client)?;
        hellas_auth::signature::verify_digest_signature(
            &client.node.public_key(),
            client_signature,
            id,
        )
        .map_err(|_| GrantError::Signature)?;
        Ok(id)
    }

    /// Probe an uncertain proposal without its body. Authenticate first; known
    /// work returns its original co-signature before current admission checks.
    /// An unknown expired proposal is conclusively refused before input decode.
    /// `client` is the channel's principal and the node key its credential binds.
    pub(crate) async fn precheck_acceptance(
        &mut self,
        a: &GrantJobAuthorizationV1,
        client: crate::model::grant::ChannelClient,
        client_signature: &Signature,
        now: UnixMillis,
    ) -> Result<Option<Signature>, NodeStoreError> {
        let id = self.authenticate_proposal(a, client, client_signature)?;
        if let Some(channel) = self.state.channel(a.channel_id) {
            if let Some(job) = channel.job_book().job_by_id(id) {
                if job.authorization() == a && job.client_signature() == *client_signature {
                    return Ok(Some(
                        job.provider_signature().ok_or(NodeStoreError::Malformed)?,
                    ));
                }
                return Err(GrantError::Signature.into());
            }
            if let Some(t) = channel.job_book().terminal_by_id(id) {
                if t.outcome.authorization == *a && t.outcome.client_signature == *client_signature
                {
                    return Ok(Some(t.outcome.provider_signature));
                }
                return Err(GrantError::Signature.into());
            }
        }
        let now = now.max(self.state.now());
        self.tick(now).await?;
        self.state.check_terms(a, client, now)?;
        Ok(None)
    }
    pub(crate) async fn dispatch(
        &mut self,
        application: (&hellas_auth::authority::AuthenticatedCaller, GrantId),
        channel: ChannelId,
        work: Digest,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.check_authority()?;
        let now = now.max(self.state.now());
        let allowance = self
            .state
            .channel_binding(channel)
            .ok_or(GrantError::Unauthorized)?
            .grant;
        let execution = super::ExecutionRecord::capture(&self.state, application, allowance, now)?;
        let admission = self
            .state
            .admission(channel, work)
            .ok_or(NodeStoreError::Malformed)?;
        if !admission.accepted.same_application(&execution) {
            return Err(GrantError::Unauthorized.into());
        }
        if admission.dispatched.is_some() {
            return Ok(());
        }
        self.commit(
            now,
            Change::Dispatched {
                channel,
                work,
                execution,
            },
            false,
        )
        .await
    }
    pub(crate) async fn finish(
        &mut self,
        channel: ChannelId,
        work: Digest,
        outcome: GrantOutcome,
        result: Option<SignedResult>,
        observation: UsageObservation,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let (usage, fault) = observation.journal_fields();
        self.commit(
            now,
            Change::Terminal {
                channel,
                work,
                outcome,
                result,
                usage,
                fault,
            },
            false,
        )
        .await
    }
    pub(crate) async fn release(
        &mut self,
        channel: ChannelId,
        work: Digest,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(
            now,
            Change::Terminal {
                channel,
                work,
                outcome: GrantOutcome::Released,
                result: None,
                usage: None,
                fault: false,
            },
            false,
        )
        .await
    }
    pub(crate) async fn rotate(&mut self) -> Result<(), NodeStoreError> {
        let mut cancellation = self.cancel_on_failure();
        let checkpoint = encode(&self.state.snapshot()?)?;
        self.journal.rotate(&checkpoint).await?;
        self.checkpoint_bound
            .measured(checkpoint.len() + ledger::clock_headroom(&self.state.ledger));
        cancellation.0.clear();
        Ok(())
    }
    pub(super) async fn commit(
        &mut self,
        now: UnixMillis,
        change: Change,
        new_obligation: bool,
    ) -> Result<(), NodeStoreError> {
        self.commit_changes(now, vec![change], new_obligation).await
    }
    pub(super) async fn commit_changes(
        &mut self,
        now: UnixMillis,
        changes: Vec<Change>,
        new_obligation: bool,
    ) -> Result<(), NodeStoreError> {
        let now = self.time(now)?;
        let frame = Frame {
            namespace: JOURNAL_NAMESPACE.into(),
            now,
            changes,
        };
        let mut candidate = self.state.clone();
        if candidate.apply(&frame, false)? == Applied::Redundant {
            return Ok(());
        }
        let record = encode(&frame)?;
        let open = candidate
            .channels
            .values()
            .map(|c| c.book.jobs().len())
            .sum::<usize>();
        // Every committed state must still fit a rotation after its open jobs
        // finish. Serializing the whole state to prove it would make each
        // commit O(state), so that runs only when the bound cannot.
        let len = record.len();
        let bound =
            self.checkpoint_bound.admit(
                growth(&frame, len),
                open.saturating_mul(TERMINAL_HEADROOM),
                || {
                    Ok(encode(&candidate.snapshot()?)?.len()
                        + ledger::clock_headroom(&candidate.ledger))
                },
            )?;
        if open > MAX_OPEN_JOBS {
            return Err(GrantError::StateCapacity.into());
        }
        // Observe elapsed deadlines against the old state before an extension
        // can make it current again. A new grant cannot revive an old response
        // or execution whose authority already expired.
        self.refresh_executions(frame.now);
        self.refresh_deliveries(frame.now);
        let mut cancellation = self.cancel_on_failure();
        if self.journal.at_soft_limit_with_frames(DUTY_FRAMES) {
            let result = self.rotate().await;
            if new_obligation {
                result?;
            }
            // A rotation refused before writing leaves the reserved tail usable.
            // A failed write poisons the journal, so append still refuses that case.
        }
        self.journal.append(&record).await?;
        self.state = candidate;
        self.checkpoint_bound.commit(bound);
        self.refresh_executions(frame.now);
        self.refresh_deliveries(frame.now);
        cancellation.0.clear();
        Ok(())
    }
}
/// Most `frame` can add to a checkpoint plus its clock headroom, or
/// `usize::MAX` for a change only exact measurement bounds (configuration,
/// authority: rare, and able to end every queued job).
///
/// Admission, dispatch and settlement copy values from their frame at most
/// twice (a charge is held by the admission and its reservation). Structure
/// the frame does not carry is fixed: a work id per map, the reservation's
/// budget path, a mounted channel's identity, and settlement widening every
/// counter on that path (11 nodes x 20 counters x 8 bytes). Each fits in
/// TERMINAL_HEADROOM. Advancing the clock only widens the window ids and high
/// water that `clock_headroom` already counts; pruning only shrinks.
fn growth(frame: &Frame, len: usize) -> usize {
    use Change::{Accepted, Clock, Dispatched, Terminal};
    let bounded = |c: &Change| {
        matches!(
            c,
            Clock | Accepted { .. } | Dispatched { .. } | Terminal { .. }
        )
    };
    if !frame.changes.iter().all(bounded) {
        return usize::MAX;
    }
    len.saturating_mul(2)
        .saturating_add(frame.changes.len().saturating_mul(TERMINAL_HEADROOM))
}
impl State {
    /// Terminal pruning is reproducible from the frame cursor. Nonce high
    /// water and old generations remain, so pruning cannot permit replay.
    pub(super) fn prune(&mut self) {
        let now = self.now();
        for c in self.channels.values_mut() {
            c.book
                .terminals
                .retain(|_, t| t.outcome.authorization.delivery_deadline_ms >= now);
        }
        // A generation reset makes the previous channel unreachable: the
        // channel id embeds the generation and admission rejects a stale one.
        // Retire superseded channels once they hold no job or retained
        // terminal so repeated resets cannot exhaust MAX_CHANNELS. A
        // current-generation channel keeps its proposal nonce high-water.
        let current: std::collections::BTreeMap<GrantId, Option<u64>> = self
            .channels
            .values()
            .map(|c| (c.funding.grant, self.generation(c.funding.grant)))
            .collect();
        self.channels.retain(|_, c| {
            current.get(&c.funding.grant).copied().flatten() == Some(c.funding.generation)
                || c.book.jobs().next().is_some()
                || c.book.terminals().next().is_some()
        });
        let retained: std::collections::BTreeSet<_> = self
            .channels
            .values()
            .flat_map(|c| {
                c.book
                    .jobs()
                    .map(|j| j.work_id())
                    .chain(c.book.terminals().map(|t| t.work_id))
            })
            .collect();
        self.admissions.retain(|id, _| retained.contains(id));
        let live: std::collections::BTreeSet<_> = self
            .channels
            .values()
            .flat_map(|c| {
                c.book
                    .jobs()
                    .map(|j| (j.authorization().grant_id, j.authorization().grant_revision))
                    .chain(c.book.terminals().map(|t| {
                        (
                            t.outcome.authorization.grant_id,
                            t.outcome.authorization.grant_revision,
                        )
                    }))
            })
            .collect();
        self.history.retain(|key, _| live.contains(key));
    }
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, NodeStoreError> {
    encode_bounded(value, MAX_RECORD_BYTES).map_err(Into::into)
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, NodeStoreError> {
    decode_canonical_bounded(bytes, MAX_RECORD_BYTES).map_err(Into::into)
}

/// Application-specific resource and token constraints remain in authority.
/// A metered generation reserves its output-token bound and one token on each
/// input meter, so a used-up input or cached-input budget refuses the next
/// request (see `budget::overran`).
pub(crate) fn resource_charge(
    policy: &GrantPolicy,
    input: &PreparedInvocation,
) -> Result<Charge, NodeStoreError> {
    let mut charge = Charge::default();
    charge.set(Meter::Requests, 1);
    let output = match signed_request(policy, input)? {
        Some(SignedRequest::Responses(body)) => policy
            .responses
            .as_ref()
            .map_or(Ok(0), |resource| resource.matches(body.as_bytes()))?,
        Some(SignedRequest::Http(request)) => policy
            .http
            .as_ref()
            .map_or(Ok(0), |resource| resource.matches(&request))?,
        None => 0,
    };
    if output > 0 {
        charge.set(Meter::OutputTokens, output);
        charge.set(Meter::InputTokens, 1);
        charge.set(Meter::CachedInputTokens, 1);
        charge.set(Meter::CacheWriteTokens, 1);
    }
    Ok(charge)
}

/// What a metered generation is charged when it settles without verified
/// usage: the vendor may have processed all of its input, so the input
/// charged is at least the request's own size in bytes (for text, tokens are
/// never more than bytes), all of it uncached since nothing reported a cache
/// hit. `reserved` is what admission reserved, so the request is not checked
/// or parsed again. `None` for work that is not a metered generation.
pub(crate) fn unverified_charge(
    policy: &GrantPolicy,
    input: &PreparedInvocation,
    reserved: Charge,
) -> Result<Option<Charge>, NodeStoreError> {
    Ok(metered_request_bytes(policy, input, reserved)?
        .map(|request_bytes| charge_for_request_size(reserved, request_bytes)))
}

fn metered_request_bytes(
    policy: &GrantPolicy,
    input: &PreparedInvocation,
    reserved: Charge,
) -> Result<Option<u64>, NodeStoreError> {
    if reserved.get(Meter::InputTokens) == 0 {
        return Ok(None);
    }
    let request_bytes = match signed_request(policy, input)? {
        Some(SignedRequest::Responses(body)) => body.as_bytes().len(),
        // A compressed body is counted at its decoded size.
        Some(SignedRequest::Http(request)) => {
            let body = request.body().map_err(|_| GrantError::Malformed)?;
            hellas_fetch::usage::decode_request_body(
                crate::model::grant::resource::request_encoding(&request)?,
                &body,
            )
            .map_err(|_| GrantError::Malformed)?
            .len()
        }
        None => return Ok(None),
    };
    Ok(Some(request_bytes as u64))
}

pub(super) fn charge_for_request_size(reserved: Charge, request_bytes: u64) -> Charge {
    let mut charge = reserved;
    charge.set(Meter::InputTokens, request_bytes.max(1));
    charge.set(Meter::CachedInputTokens, 0);
    charge.set(Meter::CacheWriteTokens, 0);
    charge.set(Meter::UsdMicros, 0);
    charge
}

enum SignedRequest {
    Responses(hellas_rpc::JsonBytes),
    Http(hellas_fetch::http::HttpFetchRequest),
}

/// The signed request of a Fetch job under a Responses or HTTP resource.
fn signed_request(
    policy: &GrantPolicy,
    input: &PreparedInvocation,
) -> Result<Option<SignedRequest>, NodeStoreError> {
    let fetch = policy
        .invocation_policy
        .candidates_for(input.manifest())
        .any(|a| matches!(a, hellas_rpc::protocol::invocation::Admission::Fetch { .. }));
    if !fetch {
        return Ok(None);
    }
    let artifact = input.input.artifacts.first().ok_or(GrantError::Malformed)?;
    let events: Vec<hellas_rpc::InputEventEnvelope> =
        hellas_rpc::protocol::value::decode_canonical_dag_cbor(artifact.bytes.as_bytes())
            .map_err(|_| GrantError::Malformed)?;
    let signed =
        hellas_rpc::fetch::verify_input_events(&events).map_err(|_| GrantError::Malformed)?;
    let parameters = hellas_rpc::protocol::invocation::fetch::Parameters::from_canonical_bytes(
        input.input.parameters.as_bytes(),
    )
    .map_err(|_| GrantError::Malformed)?;
    Ok(match parameters.contract.schema() {
        hellas_rpc::FetchSchema::StatelessResponsesV1 if policy.responses.is_some() => {
            Some(SignedRequest::Responses(signed.body))
        }
        hellas_rpc::FetchSchema::HttpV1 if policy.http.is_some() => Some(SignedRequest::Http(
            hellas_fetch::http::HttpFetchRequest::decode(signed.body.as_bytes())
                .map_err(|_| GrantError::Malformed)?,
        )),
        _ => None,
    })
}

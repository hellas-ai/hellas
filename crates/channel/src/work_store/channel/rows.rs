//! A channel's rows in the home database. The bodies of its jobs are not among
//! them.
use super::codec::*;
use super::purchase::{BoughtJob, PurchaseState};
use super::*;
use crate::model::bundle::SetupId;
use crate::model::work::encode_kernel;
use crate::work_store::Setups;
use hellas_rpc::protocol::content::{decode_reference, encode_reference};
use hellas_rpc::protocol::value::{canonical_dag_cbor, decode_dag_cbor};
use sqlx::{SqliteConnection, query_file, query_file_as};

/// `paid_channel`, without its key.
#[derive(PartialEq)]
struct ChannelRow {
    cursor_height: i64,
    cursor_payload: Vec<u8>,
    client_signed: i64,
    client_banked: i64,
    client_unpaid: i64,
    client_nonce: i64,
    provider_signed: i64,
    provider_banked: i64,
    provider_unpaid: i64,
    provider_nonce: i64,
    pending_proposal: Option<Vec<u8>>,
    contest: Option<Vec<u8>>,
    close_intent: Option<Vec<u8>>,
    agreed_consent: Option<Vec<u8>>,
    close_prepared: Option<Vec<u8>>,
    close_responded: Option<Vec<u8>>,
    edge_consumed: Option<Vec<u8>>,
    settlement: Option<Vec<u8>>,
    client_violation: Option<Vec<u8>>,
    provider_violation: Option<Vec<u8>>,
}

impl ChannelRow {
    fn of(state: &Channel) -> Self {
        let funding = &state.funding;
        let [client, provider] = &state.ledger;
        let nonce = |payer| state.proposal_nonce_high_water(payer).cast_signed();
        let violation = |side| state.violation(side).map(encode_kernel);
        Self {
            cursor_height: funding.cursor.0.cast_signed(),
            cursor_payload: funding.cursor.1.to_vec(),
            client_signed: funding.highest_signed[0].cast_signed(),
            client_banked: client.credited_cumulative().cast_signed(),
            client_unpaid: client.released_unpaid().cast_signed(),
            client_nonce: nonce(Side::A),
            provider_signed: funding.highest_signed[1].cast_signed(),
            provider_banked: provider.credited_cumulative().cast_signed(),
            provider_unpaid: provider.released_unpaid().cast_signed(),
            provider_nonce: nonce(Side::B),
            pending_proposal: state
                .book
                .pending_proposal
                .map(|work| work.as_bytes().to_vec()),
            contest: funding.pending.as_ref().map(encode_kernel),
            close_intent: funding.close_intent.as_ref().map(encode_kernel),
            agreed_consent: state.agreed_consent().map(|consent| consent.encode()),
            close_prepared: state.close_prepared().map(encode_kernel),
            close_responded: state.close_responded().map(encode_kernel),
            edge_consumed: funding.edge_consumed.as_ref().map(encode_consumed),
            settlement: funding.settlement.as_deref().map(encode_settlement),
            client_violation: violation(Side::A),
            provider_violation: violation(Side::B),
        }
    }

    fn fill(self, state: &mut Channel) -> Result<(), ChannelStateError> {
        fn kernel<T: Decode>(stored: Option<Vec<u8>>) -> Result<Option<T>, ChannelStateError> {
            decoded(stored, |bytes| T::decode_exact(bytes).ok())
        }
        let ledger = |banked: i64, unpaid: i64| {
            CreditLedger::restore(banked.cast_unsigned(), unpaid.cast_unsigned())
        };
        state.ledger = [
            ledger(self.client_banked, self.client_unpaid),
            ledger(self.provider_banked, self.provider_unpaid),
        ];
        state.book.proposal_nonces = BTreeMap::from([
            (Side::A, self.client_nonce.cast_unsigned()),
            (Side::B, self.provider_nonce.cast_unsigned()),
        ]);
        state.book.pending_proposal = self.pending_proposal.map(digest).transpose()?;
        let funding = &mut state.funding;
        funding.highest_signed = [self.client_signed, self.provider_signed].map(i64::cast_unsigned);
        funding.cursor = (
            self.cursor_height.cast_unsigned(),
            array(self.cursor_payload)?,
        );
        funding.pending = kernel(self.contest)?;
        funding.close_intent = kernel(self.close_intent)?;
        funding.agreed_consent = decoded(
            self.agreed_consent,
            crate::work_close::AgreedConsent::decode,
        )?
        .map(Box::new);
        funding.close_prepared = kernel(self.close_prepared)?.map(Box::new);
        funding.close_responded = kernel(self.close_responded)?.map(Box::new);
        funding.edge_consumed = decoded(self.edge_consumed, decode_consumed)?;
        funding.settlement = decoded(self.settlement, decode_settlement)?.map(Box::new);
        funding.violation = [
            kernel(self.client_violation)?.map(Box::new),
            kernel(self.provider_violation)?.map(Box::new),
        ];
        Ok(())
    }
}

/// `paid_job`, without its channel.
struct JobRow {
    work: Vec<u8>,
    phase: i64,
    authorization: Vec<u8>,
    selection: Option<Vec<u8>>,
    client_signature: Vec<u8>,
    provider_signature: Option<Vec<u8>>,
    result: Option<Vec<u8>>,
    root: Option<Vec<u8>>,
    witness: Option<Vec<u8>>,
    outcome: Option<Vec<u8>>,
}

/// What a job's row can change to. Everything else in it is fixed by the
/// proposal, except its cached bodies, which are not in it.
#[derive(PartialEq)]
struct Held<'a> {
    stage: Option<&'a JobStage>,
    ended: Option<&'a JobTerminal>,
    root: Option<&'a ContentRef>,
    witness: Option<&'a SignedWorkResult>,
}

impl<'a> Held<'a> {
    fn of(state: &'a Channel, work: &Digest) -> Self {
        Self {
            stage: state.book.jobs.get(work).map(|job| &job.stage),
            ended: state.book.terminals.get(work),
            root: state.funding.retained_roots.get(work),
            witness: state.funding.result_witnesses.get(work),
        }
    }
}

impl JobRow {
    fn of(state: &Channel, work: &Digest) -> Result<Option<Self>, ChannelStateError> {
        let job = state.book.jobs.get(work);
        let ended = state.book.terminals.get(work);
        let (phase, proposal) = match (job, ended) {
            (Some(job), _) => (job.phase(), job.into()),
            (None, Some(ended)) => (ended.phase, ended.proposal.clone()),
            (None, None) => return Ok(None),
        };
        let selection = proposal.selection.as_ref().map(canonical_dag_cbor);
        let held = Held::of(state, work);
        Ok(Some(Self {
            work: work.as_bytes().to_vec(),
            phase: phase.code().into(),
            authorization: encode_kernel(&proposal.authorization),
            selection: selection
                .transpose()
                .map_err(|_| ChannelStateError::Malformed)?,
            client_signature: proposal.payer_signature.as_bytes().to_vec(),
            provider_signature: proposal
                .worker_signature
                .map(|signature| signature.as_bytes().to_vec()),
            result: job
                .and_then(JobState::result)
                .map(|&(result, signature)| encode_kernel(&SignedWorkResult { result, signature })),
            root: held.root.map(|root| encode_reference(*root)),
            witness: held.witness.map(encode_kernel),
            outcome: ended.map(|ended| encode_outcome(&ended.outcome)),
        }))
    }

    /// Adds the job to `state`, with the bodies `cached` still has of it.
    fn fill(
        self,
        state: &mut Channel,
        cached: &mut BTreeMap<Digest, JobState>,
    ) -> Result<(), ChannelStateError> {
        let work = digest(self.work)?;
        let phase = JobPhase::from_code(
            u8::try_from(self.phase).map_err(|_| ChannelStateError::Malformed)?,
        )?;
        let proposal = ArchivedProposal {
            selection: decoded(self.selection, |bytes| decode_dag_cbor(bytes).ok())?,
            authorization: WorkAuthorization::decode_exact(&self.authorization)
                .map_err(|_| ChannelStateError::Malformed)?,
            payer_signature: signature(self.client_signature)?,
            worker_signature: self.provider_signature.map(signature).transpose()?,
        };
        let root = decoded(self.root, decode_reference)?;
        state
            .funding
            .retained_roots
            .extend(root.map(|root| (work, root)));
        let witness = decoded(self.witness, |bytes| {
            SignedWorkResult::decode_exact(bytes).ok()
        })?;
        state
            .funding
            .result_witnesses
            .extend(witness.map(|signed| (work, signed)));
        if let Some(outcome) = decoded(self.outcome, decode_outcome)? {
            let ended = JobTerminal {
                work_id: work,
                phase,
                proposal: Box::new(proposal),
                outcome,
            };
            state.book.terminals.insert(work, ended);
            return Ok(());
        }
        let result = decoded(self.result, |bytes| {
            SignedWorkResult::decode_exact(bytes).ok()
        })?;
        let mut job = JobState::proposed(
            proposal.authorization,
            work,
            proposal.selection,
            proposal.payer_signature,
        );
        job.stage = JobStage::stored(
            phase,
            proposal.worker_signature,
            result.map(|signed| (signed.result, signed.signature)),
        )
        .ok_or(ChannelStateError::Malformed)?;
        if let Some(cached) = cached.remove(&work) {
            job.prepared_input = cached.prepared_input;
            job.transcript = cached.transcript;
        }
        state.book.jobs.insert(work, job);
        Ok(())
    }
}

/// Reads the channel into `state`, which keeps the bodies it has cached.
/// `false` when the channel has no rows yet.
pub(super) async fn load(
    db: &mut SqliteConnection,
    setups: &Setups,
    state: &mut Channel,
) -> Result<bool, WorkStoreError> {
    let id = SetupId::from(state.channel().edge());
    let (chain, side, setup) = setups.key(&id);
    let row = query_file_as!(ChannelRow, "queries/paid_channel.sql", chain, side, setup)
        .fetch_optional(&mut *db)
        .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    row.fill(state)?;
    let mut cached = std::mem::take(&mut state.book.jobs);
    state.book.terminals.clear();
    state.funding.retained_roots.clear();
    state.funding.result_witnesses.clear();
    for row in query_file_as!(JobRow, "queries/paid_jobs.sql", chain, side, setup)
        .fetch_all(db)
        .await?
    {
        row.fill(state, &mut cached)?;
    }
    Ok(true)
}

/// Writes what `next` changes in `saved`, or all of it when nothing is saved.
pub(super) async fn save(
    db: &mut SqliteConnection,
    setups: &Setups,
    saved: Option<&Channel>,
    next: &Channel,
) -> Result<(), WorkStoreError> {
    let id = SetupId::from(next.channel().edge());
    let (chain, side, setup) = setups.key(&id);
    let row = ChannelRow::of(next);
    if saved.is_none_or(|saved| ChannelRow::of(saved) != row) {
        query_file!(
            "queries/paid_channel_save.sql",
            chain,
            side,
            setup,
            row.cursor_height,
            row.cursor_payload,
            row.client_signed,
            row.client_banked,
            row.client_unpaid,
            row.client_nonce,
            row.provider_signed,
            row.provider_banked,
            row.provider_unpaid,
            row.provider_nonce,
            row.pending_proposal,
            row.contest,
            row.close_intent,
            row.agreed_consent,
            row.close_prepared,
            row.close_responded,
            row.edge_consumed,
            row.settlement,
            row.client_violation,
            row.provider_violation
        )
        .execute(&mut *db)
        .await?;
    }
    let Some(saved) = saved else {
        return Ok(());
    };
    for work in works(next) {
        if Held::of(saved, work) == Held::of(next, work) {
            continue;
        }
        let Some(row) = JobRow::of(next, work)? else {
            continue;
        };
        query_file!(
            "queries/paid_job_save.sql",
            chain,
            side,
            setup,
            row.work,
            row.phase,
            row.authorization,
            row.selection,
            row.client_signature,
            row.provider_signature,
            row.result,
            row.root,
            row.witness,
            row.outcome
        )
        .execute(&mut *db)
        .await?;
        let bought = BoughtJob::of(next, work);
        if let Some(bought) = bought.filter(|_| bought != BoughtJob::of(saved, work)) {
            let nonce = bought.nonce.cast_signed();
            let (request, state) = (bought.request.as_bytes().as_slice(), bought.state.name());
            query_file!(
                "queries/paid_purchase_save.sql",
                chain,
                side,
                setup,
                nonce,
                row.work,
                request,
                state
            )
            .execute(&mut *db)
            .await?;
        }
    }
    for work in works(saved) {
        if !next.book.jobs.contains_key(work) && !next.book.terminals.contains_key(work) {
            let work = work.as_bytes().as_slice();
            query_file!("queries/paid_job_forget.sql", chain, side, setup, work)
                .execute(&mut *db)
                .await?;
        }
    }
    Ok(())
}

/// Every job of the channel that has a row.
fn works(state: &Channel) -> impl Iterator<Item = &Digest> {
    state.book.jobs.keys().chain(state.book.terminals.keys())
}

/// How far a channel has come, for a reader that does not claim it.
pub struct ChannelProgress {
    /// The last block this side read the channel at.
    pub height: u64,
    pub settlement: Option<Settlement>,
}

impl Setups {
    /// How far the opening's channel has come. `None` before it was first claimed.
    pub async fn progress(&self, id: SetupId) -> Result<Option<ChannelProgress>, WorkStoreError> {
        let Some(mut db) = self.database().read().await? else {
            return Ok(None);
        };
        let (chain, side, setup) = self.key(&id);
        let row = query_file!("queries/paid_channel_progress.sql", chain, side, setup)
            .fetch_optional(&mut *db)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(ChannelProgress {
            height: row.cursor_height.cast_unsigned(),
            settlement: decoded(row.settlement, decode_settlement)?,
        }))
    }

    /// The job this side proposed on the opening's channel with `nonce`.
    pub async fn bought(
        &self,
        id: SetupId,
        nonce: u64,
    ) -> Result<Option<BoughtJob>, WorkStoreError> {
        let Some(mut db) = self.database().read().await? else {
            return Ok(None);
        };
        let (chain, side, setup) = self.key(&id);
        let key = nonce.cast_signed();
        let row = query_file!("queries/paid_purchase.sql", chain, side, setup, key)
            .fetch_optional(&mut *db)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(BoughtJob {
            nonce,
            work: digest(row.work)?,
            request: digest(row.request)?,
            state: PurchaseState::from_name(&row.state).ok_or(ChannelStateError::Malformed)?,
        }))
    }
}

fn decoded<T>(
    stored: Option<Vec<u8>>,
    decode: impl FnOnce(&[u8]) -> Option<T>,
) -> Result<Option<T>, ChannelStateError> {
    stored
        .map(|bytes| decode(&bytes).ok_or(ChannelStateError::Malformed))
        .transpose()
}
fn array<const N: usize>(stored: Vec<u8>) -> Result<[u8; N], ChannelStateError> {
    stored.try_into().map_err(|_| ChannelStateError::Malformed)
}
fn digest(stored: Vec<u8>) -> Result<Digest, ChannelStateError> {
    array(stored).map(Digest::from_bytes)
}
fn signature(stored: Vec<u8>) -> Result<Sig, ChannelStateError> {
    array(stored).map(Sig::from_bytes)
}

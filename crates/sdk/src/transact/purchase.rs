//! One purchase's durable record. This contains identifiers only, never input or output.
use crate::job::Job;
use crate::node::operations::{Catalog, Change, Completion, Operation, Row, fixed};
use hellas_auth::Digest;
use hellas_chain::chain_dir::ChainDir;
use hellas_channel::model::bundle::SetupId;
use hellas_channel::model::work::{PrivateRecord, WorkAuthorization, work_id};
use hellas_channel::work_store::channel::purchase::{
    PurchaseDisposition, PurchaseTerminal, PurchaseTracking,
};
use hellas_private::StoreLocation;

#[derive(Debug, thiserror::Error)]
pub enum PurchaseError {
    #[error(
        "unfinished purchase {work} cannot resume: {reason}. No new charge. Resume or settle the original channel."
    )]
    Unfinished { work: String, reason: &'static str },
    #[error("this operation is outstanding in another command; retry when it stops")]
    Busy,
    #[error("the operation's record does not describe this job")]
    Identity,
    #[error("another command has since changed this operation")]
    Stale,
    #[error("this job has a purchase that nothing selects; reconcile it before starting another")]
    Unselected,
    #[error("several providers hold a purchase of this job; choose one")]
    Ambiguous,
    #[error("incompatible operation catalog at {}", .0.display())]
    Incompatible(std::path::PathBuf),
    #[error("operation catalog commit unconfirmed, retry the same operation: {0}")]
    Commit(#[source] sqlx::Error),
    #[error("operation catalog: {0}")]
    Catalog(#[source] sqlx::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl From<sqlx::Error> for PurchaseError {
    fn from(error: sqlx::Error) -> Self {
        const SQLITE_BUSY: i32 = 5;
        let code = error
            .as_database_error()
            .and_then(|error| error.code()?.parse::<i32>().ok());
        if code.is_some_and(|code| code & 0xff == SQLITE_BUSY) {
            Self::Busy
        } else {
            Self::Catalog(error)
        }
    }
}
type Result<T> = std::result::Result<T, PurchaseError>;

impl Row {
    pub(crate) fn paid_price(&self) -> Result<u64> {
        Ok(u64::from_be_bytes(fixed(self.price.as_ref())?))
    }

    fn tracking(&self, journals: &StoreLocation) -> Result<Option<PurchaseTracking>> {
        if self.setup.is_none() {
            return Ok(None);
        }
        Ok(Some(PurchaseTracking::new(
            journals,
            Digest::from_bytes(fixed(self.channel.as_ref())?),
            Digest::from_bytes(fixed(self.request.as_ref())?),
        )))
    }

    pub(crate) fn bound_channel(&self) -> Option<(Digest, SetupId)> {
        Some((
            Digest::from_bytes(fixed(self.channel.as_ref()).ok()?),
            SetupId::from_bytes(fixed(self.setup.as_ref()).ok()?),
        ))
    }

    /// Only proof of expiry before acceptance permits an automatic replacement.
    pub(crate) fn expired_before_acceptance(&self, journals: &StoreLocation) -> Result<bool> {
        let Some(proposal) = Proposal::from_row(self)? else {
            return Ok(false);
        };
        if let Some(outcome) = proposal.outcome {
            return Ok(outcome.disposition == PurchaseDisposition::NotAccepted);
        }
        let tracking = self.tracking(journals)?.ok_or(PurchaseError::Identity)?;
        let Some(terminal) = tracking.read()? else {
            return Ok(false);
        };
        proposal.check_terminal(self.paid_price()?, terminal)?;
        Ok(terminal.disposition == PurchaseDisposition::NotAccepted)
    }
}

/// Written once, before the proposal can leave the process, so recovery reuses
/// this exact nonce and attaches only an acceptance of this exact request.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Proposal {
    channel: [u8; 32],
    nonce: u64,
    request_commitment: [u8; 32],
    accepted: Option<Accepted>,
    outcome: Option<Outcome>,
}

impl Proposal {
    fn from_row(row: &Row) -> Result<Option<Self>> {
        let work = || fixed(row.work.as_ref());
        Ok(if row.setup.is_some() {
            let (channel, _) = row.bound_channel().ok_or(PurchaseError::Identity)?;
            Some(Proposal {
                channel: *channel.as_bytes(),
                nonce: u64::from_be_bytes(fixed(row.nonce.as_ref())?),
                request_commitment: fixed(row.request.as_ref())?,
                accepted: row
                    .authorization
                    .clone()
                    .map(|authorization| {
                        Ok::<_, PurchaseError>(Accepted {
                            work: work()?,
                            authorization,
                        })
                    })
                    .transpose()?,
                outcome: row
                    .disposition
                    .map(|disposition| {
                        Ok::<_, PurchaseError>(Outcome {
                            work: work()?,
                            disposition: match disposition {
                                0 => PurchaseDisposition::NotAccepted,
                                1 => PurchaseDisposition::Unpaid,
                                2 => PurchaseDisposition::Paid,
                                _ => return Err(PurchaseError::Identity),
                            },
                        })
                    })
                    .transpose()?,
            })
        } else {
            None
        })
    }

    fn check_terminal(&self, price: u64, terminal: PurchaseTerminal) -> Result<()> {
        if terminal.channel != self.channel
            || terminal.request != self.request_commitment
            || terminal.nonce != self.nonce
            || terminal.price != price
        {
            return Err(PurchaseError::Identity);
        }
        self.check_outcome(Outcome {
            work: terminal.work,
            disposition: terminal.disposition,
        })
    }

    /// The acceptance this record retains, checked against its own channel.
    fn retained_acceptance(
        &self,
        price: u64,
        state: &hellas_channel::work_store::Channel,
    ) -> Result<Option<Digest>> {
        let Some(accepted) = &self.accepted else {
            return Ok(None);
        };
        let channel = state.channel().id();
        let authorization = WorkAuthorization::decode(&accepted.authorization)
            .map_err(|_| PurchaseError::Identity)?;
        let work = Digest::from_bytes(accepted.work);
        if authorization.channel_id != channel
            || authorization.worker == state.side()
            || authorization.proposal_nonce != self.nonce
            || authorization.price != price
            || *authorization.request_commitment.as_bytes() != self.request_commitment
            || work_id(state.channel(), &authorization) != work
        {
            return Err(PurchaseError::Identity);
        }
        Ok(Some(work))
    }

    fn check_outcome(&self, outcome: Outcome) -> Result<()> {
        if self.accepted.as_ref().is_some_and(|accepted| {
            outcome.disposition == PurchaseDisposition::NotAccepted || accepted.work != outcome.work
        }) || self.outcome.is_some_and(|held| held != outcome)
        {
            return Err(PurchaseError::Identity);
        }
        Ok(())
    }
}

/// A terminal must identify exactly this request and proposal nonce.
fn channel_terminal(
    state: &hellas_channel::work_store::Channel,
    request: &[u8; 32],
    nonce: u64,
) -> Result<Option<PurchaseTerminal>> {
    let mut matches = state.terminals().filter(|terminal| {
        let auth = &terminal.proposal.authorization;
        auth.worker != state.side()
            && auth.request_commitment.as_bytes() == request
            && nonce == auth.proposal_nonce
    });
    let found = matches.next();
    if matches.next().is_some() {
        return Err(PurchaseError::Identity);
    }
    found
        .map(|t| PurchaseTerminal::from_terminal(t).ok_or(PurchaseError::Identity))
        .transpose()
}

/// Authorization metadata binds a retained acceptance after the active job is archived.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Accepted {
    work: [u8; 32],
    authorization: Vec<u8>,
}

/// Terminal work, kept so a paid attempt whose result was lost is refused
/// offline and its completion can be bound to its work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Outcome {
    work: [u8; 32],
    disposition: PurchaseDisposition,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PurchaseTarget {
    pub network: String,
    pub provider: hellas_client::ProviderAddress,
}

/// What a journal read proves about a purchase, before any of it is stored.
#[derive(Default)]
pub(crate) struct Finding {
    work: Option<Digest>,
    /// The accepted authorization, when the catalog does not hold it yet.
    accepted: Option<Vec<u8>>,
    disposition: Option<PurchaseDisposition>,
}

/// The catalog row is the only live record, held under a single-writer lease.
pub(crate) struct Purchase {
    pub(crate) operation: Operation,
    journal_root: StoreLocation,
}
impl Purchase {
    pub(crate) fn bound_channel(&self) -> Option<(Digest, SetupId)> {
        self.operation.row().bound_channel()
    }

    /// Own the purchase `terms` describes on `chain`, reserving it if `create`.
    /// A terminal its channel has already handed over is recorded first.
    pub(crate) async fn open(chain: &ChainDir, terms: &Row, create: bool) -> Result<Self> {
        let catalog = Catalog::paid(chain, create)
            .await?
            .ok_or(PurchaseError::Identity)?;
        if create && !catalog.reserve(terms).await? {
            // The job already selects another purchase, or this ID is held.
            let selector = None;
            let row = Row {
                selector,
                ..terms.clone()
            };
            catalog.reserve(&row).await?;
        }
        let mut purchase = Self {
            operation: catalog.own(terms).await?,
            journal_root: chain.client_journals(&terms.provider),
        };
        purchase.take_handoff().await?;
        Ok(purchase)
    }

    /// Record the terminal this purchase's channel handed over, or that the
    /// provider acknowledged its payment.
    pub(crate) async fn take_handoff(&mut self) -> Result<()> {
        let Some(tracking) = self.operation.row().tracking(&self.journal_root)? else {
            return Ok(());
        };
        if self.outcome().is_some() && !self.payment_pending() {
            tracking.finish()?;
            return Ok(());
        }
        let terminal = tracking.read()?;
        if let Some(ack) = tracking.acknowledged()? {
            if ack.disposition != PurchaseDisposition::Paid || terminal.is_some_and(|t| t != ack) {
                return Err(PurchaseError::Identity);
            }
            self.finding(ack)?;
            self.paid(Digest::from_bytes(ack.work)).await?;
        } else if let Some(terminal) = terminal {
            let finding = self.finding(terminal)?;
            self.note(finding).await?;
        }
        Ok(())
    }

    fn tracking(&self) -> Result<PurchaseTracking> {
        self.operation
            .row()
            .tracking(&self.journal_root)?
            .ok_or(PurchaseError::Identity)
    }

    /// The outcome its channel handed over, checked against this proposal.
    fn finding(&self, terminal: PurchaseTerminal) -> Result<Finding> {
        let row = self.operation.row();
        Proposal::from_row(row)?
            .ok_or(PurchaseError::Identity)?
            .check_terminal(row.paid_price()?, terminal)?;
        Ok(Finding {
            work: Some(Digest::from_bytes(terminal.work)),
            accepted: None,
            disposition: Some(terminal.disposition),
        })
    }

    /// The authenticated caller, including its home, must own the reservation
    /// even before a channel has been funded or a provider marked bound.
    pub(crate) fn ensure_scope(
        &self,
        chain: &ChainDir,
        owner: &[u8],
        provider: hellas_client::ProviderAddress,
    ) -> Result<()> {
        let row = self.operation.row();
        if self.operation.directory().as_path() != chain.client().as_path()
            || row.owner != owner
            || row.network != chain.network().as_str()
            || row.provider()? != provider
        {
            return Err(PurchaseError::Identity);
        }
        Ok(())
    }

    pub(crate) fn ensure_job(&self, job: &Job) -> Result<()> {
        let row = self.operation.row();
        if row.job.as_deref() != Some(job.digest().as_bytes())
            || row.paid_price()? != job.price()
            || row.input != job.input().tracking_digest().as_bytes()
        {
            return Err(PurchaseError::Identity);
        }
        Ok(())
    }

    pub(crate) fn ensure_chain(&self, session: &crate::paid_client::PaidWorkSession) -> Result<()> {
        let descriptor = session.descriptor();
        let buyer = descriptor
            .channel()
            .payment_terms()
            .parties
            .get(hellas_kernel::Side::A);
        if !self.has_target() || descriptor.fixed_price() != self.operation.row().paid_price()? {
            return Err(PurchaseError::Identity);
        }
        self.ensure_scope(
            session.chain(),
            &buyer.owner().to_bytes(),
            session.execution_target().provider,
        )
    }

    /// Bind a target before funding. Returns true only when this handle wrote
    /// a new binding; an existing binding never authorizes fresh funding.
    pub(crate) async fn bind_funding(
        &mut self,
        target: PurchaseTarget,
        funding: Option<[u8; 16]>,
    ) -> Result<bool> {
        self.operation
            .bind_funding(&target.network, target.provider, funding)
            .await
    }

    pub(crate) fn funding(&self) -> Result<Option<[u8; 16]>> {
        self.operation.row().funding()
    }

    pub(crate) fn has_target(&self) -> bool {
        self.operation.row().bound != 0
    }

    pub(crate) fn work_id(&self) -> Option<Digest> {
        self.operation.row().work_id()
    }

    /// Terminal work and whether it was paid.
    pub(crate) fn outcome(&self) -> Option<(Digest, bool)> {
        let disposition = self.operation.row().disposition?;
        Some((
            self.work_id()?,
            disposition == PurchaseDisposition::Paid as i64,
        ))
    }

    /// Recover the accepted identity from the channel journal, which is
    /// committed before the caller marker records an outcome. Channel replay
    /// has checked both signatures. The request commitment distinguishes this
    /// intent from a later attempt that reused a nonce never proposed here.
    pub(crate) fn accepted(&self, state: &hellas_channel::work_store::Channel) -> Result<Finding> {
        let row = self.operation.row();
        let Some(proposal) = Proposal::from_row(row)? else {
            return Ok(Finding::default());
        };
        let channel = state.channel().id();
        if proposal.channel != *channel.as_bytes() {
            return Err(PurchaseError::Identity);
        }
        if let Some(work) = proposal.retained_acceptance(row.paid_price()?, state)?
            && let Some(terminal) = state.terminal_by_id(work)
        {
            if terminal.phase == hellas_channel::work_store::JobPhase::HalfSigned {
                return Err(PurchaseError::Identity);
            }
            return Ok(Finding {
                work: Some(work),
                ..Finding::default()
            });
        }
        let Some(job) = state.jobs_paid_by(state.side()).find(|job| {
            job.authorization().worker == state.side().other()
                && job.authorization().proposal_nonce == proposal.nonce
        }) else {
            return if proposal.accepted.is_some()
                || proposal.nonce <= state.proposal_nonce_high_water(state.side())
            {
                Err(self.unfinished(
                    "the proposal nonce was consumed but no active request-bound acceptance remains",
                ))
            } else {
                Ok(Finding::default())
            };
        };
        let authorization = job.authorization();
        if authorization.channel_id != channel || authorization.price != row.paid_price()? {
            return Err(PurchaseError::Identity);
        }
        if job.provider_signature().is_none() {
            return Ok(Finding::default());
        }
        if proposal.request_commitment != *authorization.request_commitment.as_bytes() {
            return Err(PurchaseError::Identity);
        }
        // Retained input additionally checks this job and attempt's request
        // nonce. The durable commitment carries that binding through replay.
        if !job.prepared_input().is_empty() {
            use hellas_rpc::protocol::invocation::{MAX_INVOCATION_BYTES, PreparedInvocation};
            let prepared = PreparedInvocation::from_canonical_bytes(
                job.prepared_input(),
                MAX_INVOCATION_BYTES,
            )
            .map_err(|_| PurchaseError::Identity)?;
            if prepared.request.nonce != self.request_nonce(channel, proposal.nonce)? {
                return Err(PurchaseError::Identity);
            }
        }
        let work = job.work_id();
        let accepted = match &proposal.accepted {
            Some(held) if held.work != *work.as_bytes() => return Err(PurchaseError::Identity),
            Some(_) => None,
            None => Some(authorization.encode()),
        };
        Ok(Finding {
            work: Some(work),
            accepted,
            disposition: None,
        })
    }

    /// Reconcile the same signed acceptance and terminal on live or closed journals.
    pub(crate) fn reconcile(&self, state: &hellas_channel::work_store::Channel) -> Result<Finding> {
        if let Some((work, _)) = self.outcome() {
            return Ok(Finding {
                work: Some(work),
                ..Finding::default()
            });
        }
        if let Some(proposal) = Proposal::from_row(self.operation.row())? {
            if proposal.channel != *state.channel().id().as_bytes() {
                return Err(PurchaseError::Identity);
            }
            if let Some(terminal) =
                channel_terminal(state, &proposal.request_commitment, proposal.nonce)?
            {
                return self.finding(terminal);
            }
            if let Some(terminal) = self.tracking()?.read()? {
                return self.finding(terminal);
            }
        }
        let mut finding = self.accepted(state)?;
        if let Some(work) = finding.work
            && let Some(terminal) = state.terminal_by_id(work)
        {
            finding.disposition = Some(match terminal.outcome {
                hellas_channel::work_store::TerminalOutcome::Certified { .. } => {
                    PurchaseDisposition::Paid
                }
                _ => PurchaseDisposition::Unpaid,
            });
        }
        Ok(finding)
    }

    /// Commit what a journal read found, returning the work it names.
    pub(crate) async fn note(&mut self, finding: Finding) -> Result<Option<Digest>> {
        let Finding {
            work,
            accepted,
            disposition,
        } = finding;
        if let (Some(work), Some(_)) = (work, &accepted) {
            let mut row = self.operation.row().clone();
            row.work = Some(work.as_bytes().into());
            row.authorization = accepted;
            self.operation.commit(row, Change::None).await?;
        }
        if let (Some(work), Some(disposition)) = (work, disposition) {
            self.finish(work, disposition, false).await?;
        }
        Ok(work)
    }

    /// A recorded proposal is an irrevocable intent for tracked attempts.
    pub(crate) fn has_proposal_intent(&self) -> bool {
        self.operation.row().setup.is_some()
    }

    pub(super) fn request_nonce(&self, channel: Digest, nonce: u64) -> Result<[u8; 32]> {
        let row = self.operation.row();
        Ok(crate::job::purchase_nonce(
            Digest::from_bytes(fixed(row.job.as_ref())?),
            channel,
            nonce,
            Some(&fixed(row.seed.as_ref())?),
        ))
    }

    /// Before a proposal, any retained channel to the bound target may serve it.
    pub(crate) fn ensure_channel(&self, channel: Digest, setup_id: SetupId) -> Result<()> {
        if !self.has_target()
            || (self.has_proposal_intent() && self.bound_channel() != Some((channel, setup_id)))
        {
            return Err(PurchaseError::Identity);
        }
        Ok(())
    }

    fn unfinished(&self, reason: &'static str) -> PurchaseError {
        PurchaseError::Unfinished {
            work: self
                .work_id()
                .map_or_else(|| "not yet accepted".into(), |id| id.to_string()),
            reason,
        }
    }

    /// The proposal this purchase recorded on `channel`: its nonce and request.
    pub(crate) fn proposal(&self, channel: Digest) -> Result<Option<(u64, Digest)>> {
        match Proposal::from_row(self.operation.row())? {
            Some(held) if held.channel != *channel.as_bytes() => {
                Err(self.unfinished("the original channel is unavailable"))
            }
            held => Ok(held.map(|held| (held.nonce, Digest::from_bytes(held.request_commitment)))),
        }
    }

    /// Channel, setup_id, nonce and its exact request binding must survive
    /// together, before any proposal can leave the process.
    pub(crate) async fn begin(
        &mut self,
        channel: Digest,
        setup_id: SetupId,
        nonce: u64,
        request_commitment: Digest,
    ) -> Result<()> {
        self.ensure_channel(channel, setup_id)?;
        if let Some(held) = self.proposal(channel)? {
            if held != (nonce, request_commitment) || self.outcome().is_some() {
                return Err(PurchaseError::Identity);
            }
        } else {
            let mut proposal = self.operation.row().clone();
            proposal.channel = Some(channel.as_bytes().into());
            proposal.setup = Some(setup_id.to_bytes().into());
            proposal.nonce = Some(nonce.to_be_bytes().into());
            proposal.request = Some(request_commitment.as_bytes().into());
            self.operation.commit(proposal, Change::None).await?;
        }
        self.tracking()?.register()?;
        Ok(())
    }

    pub(crate) fn payment_pending(&self) -> bool {
        self.operation.row().payment_pending != 0
    }
    /// The provider acknowledged the channel's certificate.
    pub(crate) async fn paid(&mut self, work: Digest) -> Result<()> {
        self.finish(work, PurchaseDisposition::Paid, true).await
    }
    /// Record only after the channel journal durably retires this unpaid result.
    pub(crate) async fn unpaid(&mut self, work: Digest) -> Result<()> {
        self.finish(work, PurchaseDisposition::Unpaid, false).await
    }
    async fn finish(
        &mut self,
        work: Digest,
        disposition: PurchaseDisposition,
        acknowledged: bool,
    ) -> Result<()> {
        // A local Certified terminal proves a charge, not receipt by the provider.
        let pending =
            self.payment_pending() && disposition == PurchaseDisposition::Paid && !acknowledged;
        let mut row = self.operation.row().clone();
        let proposal = Proposal::from_row(&row)?.ok_or(PurchaseError::Identity)?;
        proposal.check_outcome(Outcome {
            work: *work.as_bytes(),
            disposition,
        })?;
        if proposal.outcome.is_none() || pending != self.payment_pending() {
            row.work = Some(work.as_bytes().into());
            row.disposition = Some(disposition as i64);
            row.payment_pending = pending.into();
            self.operation.commit(row, Change::None).await?;
            if !pending {
                self.tracking()?.finish()?;
            }
        }
        Ok(())
    }

    /// Commit the verified delivery and the action still owed before payment.
    pub(crate) async fn complete(
        &mut self,
        work: Digest,
        completion: &Completion,
        result: Option<&[u8]>,
    ) -> Result<()> {
        if self.work_id() != Some(work)
            || self
                .outcome()
                .is_some_and(|(_, paid)| paid != (completion.finished != 0))
        {
            return Err(PurchaseError::Identity);
        }
        let mut row = self.operation.row().clone();
        row.payment_pending = (completion.finished != 0 && self.outcome().is_none()).into();
        self.operation
            .commit(row, Change::Complete(completion, result))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::OperationId;
    use hellas_auth::authority::PrincipalId;

    fn chain(root: &std::path::Path, durability: hellas_private::Durability) -> ChainDir {
        ChainDir::open(
            &StoreLocation::from_home(root, durability),
            &hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet),
        )
        .unwrap()
    }

    /// A purchase of `job`, and the chain whose catalog holds it.
    fn terms(root: &std::path::Path, job: &Job, id: u8) -> (ChainDir, Row) {
        let passkey = hellas_kernel::SoftPasskey::from_secret_scalar([1; 32]).unwrap();
        let owner = hellas_auth::PublicKey::P256(passkey.party_key().to_bytes());
        let owner = PrincipalId::from_public_key(owner).unwrap();
        let chain = chain(root, hellas_private::Durability::Crash);
        let id = OperationId::from_bytes([id; 16]);
        let row = Row::purchase(chain.network(), owner, target().provider, id, job);
        (chain, row)
    }

    fn target() -> PurchaseTarget {
        let chain = hellas_chain::genesis::Chain::Devnet;
        let chain = hellas_chain::genesis::ChainProfile::known(chain);
        PurchaseTarget {
            network: chain.genesis().network_id.clone(),
            provider: hellas_client::ProviderAddress {
                enrollment: hellas_rpc::ContentId::hash(b"provider"),
                node: iroh::SecretKey::from_bytes(&[1; 32]).public(),
            },
        }
    }

    #[tokio::test]
    async fn an_unaccepted_purchase_reopens_unpaid_after_its_terminal_is_pruned() {
        use crate::execution::{Acceptance, ExecutionAttempt, Payment};
        use crate::node::{PurchaseIntent, operations::select_paid};
        use hellas_channel::test_support::channel as fixture;
        use hellas_channel::work_store::ChannelRecord;
        use hellas_kernel::Side;

        let root = tempfile::tempdir().unwrap();
        let ready = fixture::ready();
        let auth = fixture::authorization();
        let work = work_id(ready.channel(), &auth);
        let job = Job::from_input(auth.price, job().input().clone()).unwrap();
        let (chain, mut row) = terms(root.path(), &job, 1);
        let select = async |id| {
            let row = terms(root.path(), &job, id).1;
            let intent = PurchaseIntent::ContinueOrStart;
            select_paid(&chain, row, &job, intent).await.unwrap()
        };
        let selected = select(1).await;
        row.selector = Some(job.digest().to_string());
        {
            let mut purchase = Purchase::open(&chain, &row, false).await.unwrap();
            purchase.bind_funding(target(), None).await.unwrap();
            purchase
                .begin(
                    ready.channel().id(),
                    SetupId::from_bytes([2; 32]),
                    auth.proposal_nonce,
                    auth.request_commitment,
                )
                .await
                .unwrap();
        }
        let journals = chain.client_journals(&row.provider);
        let mut store = fixture::store_at(&journals, &ready, Side::A, fixture::CURSOR).await;
        fixture::commit(
            &mut store,
            ChannelRecord::JobProposed {
                selection: None,
                authorization: auth,
                client_signature: fixture::client()
                    .sign(ready.channel().job_consent(work, Side::A)),
                prepared_input: fixture::bundle_bytes(fixture::NONCE).into(),
                retained_tree: None,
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
        // The channel's handoff alone releases the job, before the buyer has
        // recorded that outcome itself.
        let next = select(2).await;
        assert_ne!(next, selected);
        let previous = ExecutionAttempt::purchase(&chain, &row, false);
        let previous = previous.await.unwrap();
        let facts = previous.inspect().await.unwrap();
        assert_eq!(
            (facts.work, facts.acceptance, facts.payment),
            (Some(work), Acceptance::Rejected, Payment::Unpaid)
        );
        drop(previous);
        assert_eq!(select(3).await, next);
    }

    #[tokio::test]
    async fn tracked_outcomes_survive_reopen_and_cannot_change() {
        let root = tempfile::tempdir().unwrap();
        let job = job();
        let channel = Digest::from_bytes([1; 32]);
        let setup_id = SetupId::from_bytes([2; 32]);
        let work = Digest::from_bytes([7; 32]);
        for paid in [false, true] {
            let (chain, row) = terms(root.path(), &job, paid.into());
            {
                let mut purchase = Purchase::open(&chain, &row, true).await.unwrap();
                purchase.bind_funding(target(), None).await.unwrap();
                purchase
                    .begin(channel, setup_id, 3, Digest::from_bytes([4; 32]))
                    .await
                    .unwrap();
                if paid {
                    purchase.paid(work).await.unwrap();
                    purchase.paid(work).await.unwrap();
                    assert!(purchase.unpaid(work).await.is_err());
                } else {
                    purchase.unpaid(work).await.unwrap();
                }
                // Retaining a verified result says nothing about its payment.
                let completion = Completion {
                    output: vec![1; 32],
                    transcript: vec![],
                    provider_key: hellas_auth::ProducerSigningKey::from_secret_bytes([1; 32])
                        .unwrap()
                        .public_key()
                        .to_string(),
                    finished: paid.into(),
                    reported: 0,
                    available: true,
                };
                purchase
                    .complete(work, &completion, Some(b"result"))
                    .await
                    .unwrap();
            }
            let recovered = Purchase::open(&chain, &row, false).await.unwrap();
            assert_eq!(recovered.bound_channel(), Some((channel, setup_id)));
            assert_eq!(recovered.outcome(), Some((work, paid)));
            assert!(recovered.has_proposal_intent());
        }
    }

    #[tokio::test]
    async fn a_stale_handle_cannot_mark_the_next_revision() {
        let root = tempfile::tempdir().unwrap();
        let job = job();
        let (chain, row) = terms(root.path(), &job, 1);
        let mut stale = Purchase::open(&chain, &row, true).await.unwrap();
        let mut next = stale.operation.row().clone();
        next.revision += 1;
        let catalog = Catalog::paid(&chain, false).await.unwrap().unwrap();
        catalog.replace_for_test(&next).await;
        assert!(matches!(
            stale.bind_funding(target(), None).await,
            Err(PurchaseError::Stale)
        ));
        assert!(!stale.has_target());
        let held = catalog.row(&next.owner, &next.network, next.id().unwrap());
        assert_eq!(held.await.unwrap(), Some(next));
    }

    #[tokio::test]
    async fn the_catalog_follows_the_selected_store_durability() {
        use hellas_private::Durability::{Crash, Power};
        for (durability, synchronous) in [(Crash, 1), (Power, 2)] {
            let root = tempfile::tempdir().unwrap();
            let chain = chain(root.path(), durability);
            let catalog = Catalog::paid(&chain, true).await.unwrap().unwrap();
            assert_eq!(catalog.synchronous_for_test().await, synchronous);
        }
    }

    #[tokio::test]
    async fn tracked_target_and_proposal_bindings_cannot_change() {
        let root = tempfile::tempdir().unwrap();
        let job = job();
        let (chain, row) = terms(root.path(), &job, 1);
        let channel = Digest::from_bytes([1; 32]);
        let setup_id = SetupId::from_bytes([2; 32]);
        {
            let mut attempt = Purchase::open(&chain, &row, true).await.unwrap();
            assert!(attempt.bind_funding(target(), None).await.unwrap());
            assert!(!attempt.bind_funding(target(), None).await.unwrap());
            let mut other = target();
            other.network = "other".into();
            assert!(attempt.bind_funding(other, None).await.is_err());
        }
        let mut attempt = Purchase::open(&chain, &row, true).await.unwrap();
        assert!(!attempt.bind_funding(target(), None).await.unwrap());
        assert_eq!(attempt.proposal(channel).unwrap(), None);
        attempt
            .begin(channel, setup_id, 3, Digest::from_bytes([4; 32]))
            .await
            .unwrap();
        assert_eq!(
            attempt.proposal(channel).unwrap(),
            Some((3, Digest::from_bytes([4; 32])))
        );
        attempt.ensure_channel(channel, setup_id).unwrap();
        assert!(
            attempt
                .ensure_channel(Digest::from_bytes([8; 32]), setup_id)
                .is_err()
        );
        let before = attempt.operation.row().clone();
        assert!(
            attempt
                .begin(channel, setup_id, 3, Digest::from_bytes([5; 32]))
                .await
                .is_err()
        );
        assert_eq!(attempt.operation.row(), &before);
        drop(attempt);
        assert!(
            Purchase::open(&chain, &row, true)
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
        let (chain, row) = terms(root.path(), &job, 1);
        let other = terms(root.path(), &job, 2).1;
        let first = Purchase::open(&chain, &row, true).await.unwrap();
        let nonce = first.request_nonce(channel, 1).unwrap();
        drop(first);
        let reopened = Purchase::open(&chain, &row, false).await.unwrap();
        assert_eq!(reopened.request_nonce(channel, 1).unwrap(), nonce);
        let second = Purchase::open(&chain, &other, true).await.unwrap();
        assert_ne!(second.request_nonce(channel, 1).unwrap(), nonce);
    }

    fn job() -> Job {
        Job::fetch(hellas_rpc::fetch::FetchTarget::Generic,
20, hellas_rpc::FetchContract::http().unwrap(), "http".into(), "request".into(), br#"{"url":"https://example.test/private-input-sentinel","method":"GET","tls":{"roots":{"mode":"web_pki"}},"max_response_bytes":4096}"#.to_vec(), hellas_rpc::Assurance::ProducerSigned).unwrap()
    }
}

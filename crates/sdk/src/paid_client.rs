//! Reusable paid-work sessions: provider authentication, admission, verified delivery,
//! journal recovery, payment, and finalized settlement. Journals are client-owned.
use commonware_runtime::{Clock as _, Supervisor as _};
use hellas_private::StoreLocation;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tracing::Instrument as _;

mod content;
mod error;
mod funding;
mod observers;
use observers::ChannelState;
pub(crate) use observers::{DaemonObserver, ObserverJournal, PayerChannels, ProviderChannels};
pub(crate) mod offer;
mod settlement;
pub use content::recover_content;
pub use error::PaidClientError;
pub use funding::{RecoveredFundingChannel, recover_funding_channels, recover_funding_intent};
pub use offer::{PaidQuote, request_paid_quote};
#[cfg(test)]
pub(crate) use settlement::RECORDED_ENROLLMENT;
pub use settlement::{
    FinalizedChannelSettlement, RetainedSettlementChannel, channel_is_settled,
    finalized_channel_settlement, retained_settlement_channels, settle_channel,
};
pub(crate) use settlement::{recover_close, settle_attempt};
type Result<T, E = PaidClientError> = std::result::Result<T, E>;
use crate::client_owner::ClientOwner;
use hellas_chain::client::RemoteLightClient;
use hellas_chain::{FinalizedWorkView as _, WorkBlocks, WorkChannelQuery};
use hellas_channel::model::acceptance::ChainNotReady;
use hellas_channel::model::offer::SignedPaidOffer;
use hellas_channel::model::setup::{ProviderChannelPolicy, WorkChannelDescriptor};
use hellas_channel::model::work::work_content;
use hellas_channel::work::{
    ChannelObserver, ClientChannel as _, ClientService, JobProposal, PaidEndpoint, propose_work,
    resume_work_proposal,
};
use hellas_channel::work_handshake::{
    PaymentAdmission, SetupEndpoint, SetupService, send_setup_exchange,
};
use hellas_channel::work_open::{SetupAdvance, SetupProgress};
use hellas_channel::work_store::SetupStore;
use hellas_client::grant::link::WorkLink as ProviderDialer;
use hellas_client::work::payment::pay_for_result;
use hellas_kernel::{EdgeId, Funding, Secp256k1Signer, Secp256k1Verifier};
use hellas_rpc::protocol::invocation::PreparedInvocation;
use hellas_store::content::{LocalStore, Scope};
use hellas_wire::ServiceMarker;
#[cfg(test)]
use hellas_wire::iroh::IrohTransport;
use iroh::endpoint::presets;
use iroh::{Endpoint, SecretKey};
use std::sync::Arc;

use crate::work_config::WorkConfig;
use hellas_channel::model::bundle::SetupId;
use hellas_channel::work::{
    OBSERVATION_MAX_AGE, OBSERVATION_POLL, OBSERVATION_SETUP_POLL, SourceHealth,
};

/// Options shared by all jobs on a paid channel.
#[derive(Clone)]
pub struct PaidWorkOptions {
    pub config: WorkConfig,
    pub content: hellas_store::content::DiskStore,
    /// Every connection must present exactly this enrollment and node.
    pub provider: hellas_client::ProviderAddress,
    /// Direct UDP addresses of `provider.node`.
    pub provider_addrs: Vec<SocketAddr>,
    pub assurance: hellas_rpc::Assurance,
    pub apple_policy: hellas_client::ApplePolicy,
    /// The most a job may cost. A quote above it is refused; a job's own
    /// signed price must equal the price the provider quotes.
    pub expected_price: u64,
    /// Every quoted term is held to these limits before funding.
    pub acceptance: hellas_channel::model::acceptance::TermsAcceptance,
    /// Bounds retries while a provider is not ready; `None` waits until done.
    /// A session's overall lifetime is controlled by its caller.
    pub timeout: Option<Duration>,
    /// The runtime the session's channel, setup and settlement are timed on.
    pub context: std::sync::Arc<commonware_runtime::tokio::Context>,
}

/// Application approval of the actual channel funding. Implementations must
/// reserve idempotently for a stable reservation ID, including after a crash
/// between approval and persistence of the signed funding intent.
/// A caller must use a distinct reservation for each deliberate funding
/// attempt and keep the same ID when recovering that attempt.
pub trait FundingApproval: Send + Sync {
    fn reservation(
        &self,
        network: hellas_kernel::NetworkId,
        provider: iroh::EndpointId,
    ) -> [u8; 16];
    fn reserve(
        &self,
        reservation: [u8; 16],
        amount: u64,
    ) -> futures::future::BoxFuture<'_, std::result::Result<(), PaidClientError>>;
    fn recover(
        &self,
        reservation: [u8; 16],
        amount: u64,
    ) -> futures::future::BoxFuture<'_, std::result::Result<(), PaidClientError>>;
}

/// Receives the validated quote immediately before a new channel is funded.
pub type QuoteObserver = Arc<dyn Fn(&PaidQuote) + Send + Sync>;

/// Funding constraints shared by native and gateway session opening.
#[derive(Clone, Default)]
pub struct SessionFundingOptions {
    /// Durable application reservation for fresh funding; omitted for callers
    /// that do not need an application-level reservation.
    pub approval: Option<Arc<dyn FundingApproval>>,
    /// Display or record the accepted terms before prompting the owner.
    pub on_quote: Option<QuoteObserver>,
}

/// The channel's readiness from a confirmation that has not lapsed, waiting
/// at most the session's `timeout` for one. See
/// [`ChannelObserver::fresh_readiness`].
async fn fresh_readiness(
    args: &PaidWorkOptions,
    client: &ClientService,
) -> Result<hellas_channel::model::setup::ReadyChannel> {
    let deadline = args.timeout.map(|timeout| args.context.current() + timeout);
    within(&args.context, deadline, "channel readiness", async {
        Ok(client.observer().fresh_readiness().await?)
    })
    .await
}

/// An open without a caller's timeout: the chain's recovery bound for each
/// of its five block-waiting stages (source selection, quote, funding, the
/// funded offer and the first observation).
const OPEN_TIMEOUT: Duration = Duration::from_secs(5 * OBSERVATION_MAX_AGE.as_secs());

/// Runs `work` until `deadline`, the one deadline of the operation it
/// belongs to; without one it waits until done.
pub(crate) async fn within<T>(
    context: &commonware_runtime::tokio::Context,
    deadline: Option<std::time::SystemTime>,
    stage: &'static str,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    // Boxed: callers bound whole stages, whose state must not be copied
    // through this frame.
    let result = crate::execution::within(context, deadline, Box::pin(work))
        .await
        .map_err(|_| PaidClientError::Timeout { stage })?;
    // A stage that gave up at this same deadline, such as source selection,
    // reports the operation's expiry rather than its own.
    match result {
        Err(_) if deadline.is_some_and(|deadline| context.current() >= deadline) => {
            Err(PaidClientError::Timeout { stage })
        }
        result => result,
    }
}

/// The one deadline of a quote or an open, with the temporary condition the
/// operation is waiting out when it passes: a chain that cannot yet give a
/// block rate, an unavailable provider, funding the provider cannot see yet.
struct Deadline {
    at: std::time::SystemTime,
    waiting: Option<PaidClientError>,
    chain: Option<RemoteLightClient>,
}

impl Deadline {
    fn new(at: std::time::SystemTime) -> Self {
        Self {
            at,
            waiting: None,
            chain: None,
        }
    }

    /// An expired operation reports what it was waiting for.
    fn finish<T>(self, result: Result<T>) -> Result<T> {
        match (result, self.waiting) {
            (Err(PaidClientError::Timeout { .. }), Some(waiting))
                if !self
                    .chain
                    .as_ref()
                    .is_some_and(RemoteLightClient::needs_finalized_source) =>
            {
                Err(waiting)
            }
            (result, _) => result,
        }
    }
}

impl PaidWorkOptions {
    /// The earlier of the caller's deadline and this session's `timeout`
    /// (or `default` without one), read once per operation.
    fn deadline(
        &self,
        caller: Option<std::time::SystemTime>,
        default: Duration,
    ) -> std::time::SystemTime {
        let own = self.context.current() + self.timeout.unwrap_or(default);
        caller.map_or(own, |at| at.min(own))
    }

    pub fn journal_root(&self) -> StoreLocation {
        self.config
            .chain
            .client_journals(&self.provider.to_string())
    }

    /// Reject impossible deadlines and collateral before connecting or signing.
    pub fn validate(&self) -> Result<()> {
        validate_terms(self.expected_price, self.timeout)
    }

    pub(crate) fn require_job(&mut self, job: &crate::job::Job) -> Result<()> {
        (self.assurance, self.apple_policy) =
            job.required_trust(self.assurance, &self.apple_policy)?;
        Ok(())
    }

    /// The trust every connection to the addressed provider must satisfy.
    pub fn trust(&self) -> hellas_client::ProviderTrustAnchor {
        self.provider.trust(
            self.assurance,
            self.apple_policy.clone(),
            crate::identity::assertion_counters(self.config.chain.home()),
        )
    }
}

/// The store-free limit checks used by [`PaidWorkOptions::validate`].
/// Provider identity and assurance are checked by [`hellas_client::ProviderAddress::trust`].
pub fn validate_terms(expected_price: u64, timeout: Option<Duration>) -> Result<()> {
    if timeout.is_some_and(|timeout| timeout.is_zero()) {
        return Err(PaidClientError::InvalidOptions("timeout must be positive"));
    }
    if expected_price == 0 {
        return Err(PaidClientError::InvalidOptions("price must be positive"));
    }
    Ok(())
}

async fn propose_client_payment(
    setup: &mut SetupEndpoint,
    owner: hellas_auth::authority::PrincipalId,
    signer: &Secp256k1Signer,
) -> Result<()> {
    let bundle = setup
        .state()
        .bundle()
        .ok_or(PaidClientError::MissingState("channel proposal"))?;
    check_client_party(bundle, owner, signer)?;
    setup.propose_payment().await?;
    Ok(())
}

fn check_client_party(
    bundle: &hellas_channel::model::bundle::ChannelSetup,
    owner: hellas_auth::authority::PrincipalId,
    signer: &Secp256k1Signer,
) -> Result<()> {
    let party = bundle.parties().get(hellas_kernel::Side::A);
    if party.owner().to_bytes() != *owner.as_bytes() {
        return Err(PaidClientError::InputMismatch("client coin owner"));
    }
    if party.signer() != signer.party_key() {
        return Err(PaidClientError::InputMismatch("client settlement identity"));
    }
    if party.payout_delegation().key() != Some(signer.party_key()) {
        return Err(PaidClientError::InputMismatch("client payout delegation"));
    }
    Ok(())
}

/// A paid result authenticated against its channel and caller input.
pub struct PaidWorkResult {
    pub setup_id: SetupId,
    pub edge: EdgeId,
    pub channel_id: hellas_auth::Digest,
    pub transcript: Vec<u8>,
    pub output: hellas_rpc::protocol::invocation::output::InvocationOutput,
    pub work_id: hellas_auth::Digest,
    /// Provider co-signature over the accepted work identity.
    pub acceptance_signature: hellas_kernel::Sig,
    pub credited_cumulative: u64,
    pub job_price: u64,
    /// Whether the outcome classifier makes this result payable. An unpaid
    /// result still carries the provider-signed response, such as a vendor's
    /// error.
    pub payable: bool,
    pub provider_key: hellas_auth::PublicKey,
    pub input: hellas_rpc::InputCommitment,
}

/// A funded channel. Its owner serializes proposal and payment exchanges;
/// accepted jobs collect concurrently through the shared journal.
/// Cancellation retains recovery state; call `run(None, true, None)` to resume it.
pub struct PaidWorkSession {
    provider_assurance: hellas_rpc::Assurance,
    args: PaidWorkOptions,
    descriptor: WorkChannelDescriptor,
    setup_id: SetupId,
    policy: ProviderChannelPolicy,
    dialer: Arc<ProviderDialer>,
    client: ClientService,
    observer: Option<SessionObserver>,
    needs_recovery: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaidChannelAdmission {
    Open,
    AwaitingSettlement,
    Settled,
}

enum SessionObserver {
    Owned(tokio::task::JoinHandle<()>),
    Daemon(Arc<observers::ObservedChannel>),
}

impl Drop for PaidWorkSession {
    fn drop(&mut self) {
        // Dropping the sole client owner removes payment authority; stop its observer.
        if let Some(SessionObserver::Owned(observer)) = &self.observer {
            observer.abort();
        }
    }
}

/// Waits for the subscribed source's next block, a defence request or `poll`.
/// A failed subscription leaves the poll and the source-health check in charge.
async fn next_wake(
    context: &commonware_runtime::tokio::Context,
    blocks: Option<&mut hellas_chain::client::FinalizedBlocks>,
    poll: Duration,
    defence: impl Future<Output = ()>,
) {
    let wait = context.sleep(poll);
    tokio::select! {
        Ok(()) = async {
            match blocks {
                Some(blocks) => blocks.next().await,
                None => std::future::pending().await,
            }
        } => {},
        () = defence => {},
        () = wait => {},
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CloseAt {
    Horizon,
    AdmissionCutoff,
}

#[expect(
    clippy::too_many_arguments,
    reason = "a step reads the channel with its source, history and close policy"
)]
pub(crate) async fn observe_client(
    client: &ChannelObserver,
    descriptor: &WorkChannelDescriptor,
    chain: &(
         impl hellas_chain::FinalizedWorkView
         + hellas_chain::work_view::ChannelHistory
         + hellas_channel::work_close::TxSink
     ),
    health: &mut SourceHealth,
    (history, history_source): (
        &mut Option<hellas_chain::work_view::CloseHistory>,
        &mut Option<RemoteLightClient>,
    ),
    validators: Option<&WorkConfig>,
    context: &commonware_runtime::tokio::Context,
    close_at: CloseAt,
) -> Result<()> {
    let woke = context.current();
    observer_read(context, woke, async {
        let mut snapshot = settlement::channel_read(chain, descriptor.channel()).await?;
        let complete = if snapshot.edge().is_none() {
            let consumed = client
                .observe_absence(snapshot.query().edge, &snapshot.observed_channel())
                .await?;
            settlement::recover_close(
                &mut snapshot,
                &consumed,
                history,
                chain,
                history_source,
                validators,
                context,
                woke + OBSERVATION_SETUP_POLL,
            )
            .await?
        } else {
            true
        };
        if complete {
            let observed = snapshot.observed_channel();
            let mut driver = client.drive()?;
            driver.advance_close(&observed, chain).await?;
            if matches!(close_at, CloseAt::AdmissionCutoff) {
                driver.close_after_last_job(chain).await?;
            }
            match descriptor.check_ready(&observed) {
                Ok(ready) => match client.observe_ready(ready).await {
                    Ok(()) | Err(hellas_channel::work::EndpointError::ObservationStale) => {}
                    Err(error) => return Err(error.into()),
                },
                Err(_) => client.observe_unavailable(observed.height).await?,
            }
        }
        if !health.record(
            snapshot.block().height,
            snapshot.certified_at_ms(),
            context.current(),
        ) {
            return Err(hellas_chain::QueryError::StateUnavailable(
                "the finalized source has not advanced to a recent block".into(),
            )
            .into());
        }
        Ok::<_, PaidClientError>(())
    })
    .await
}

async fn observer_read<T>(
    context: &commonware_runtime::tokio::Context,
    woke: std::time::SystemTime,
    read: impl Future<Output = Result<T>>,
) -> Result<T> {
    let span = hellas_rpc::request_span!(target: "hellas_request", parent: None, "paid.channel.observe", hellas.channel.role = "client");
    // One wake: a read no older than the age it is judged by.
    within(
        context,
        Some(woke + OBSERVATION_MAX_AGE),
        "channel observer",
        read.instrument(span),
    )
    .await
}

async fn run_observer(
    context: commonware_runtime::tokio::Context,
    mut journal: ObserverJournal,
    descriptor: WorkChannelDescriptor,
    mut config: WorkConfig,
    remote: Option<RemoteLightClient>,
    daemon: Option<DaemonObserver>,
) {
    let close_at = if daemon.is_some() {
        CloseAt::AdmissionCutoff
    } else {
        CloseAt::Horizon
    };
    let mut blocks = remote.as_ref().map(RemoteLightClient::watch_finalized);
    let mut chain = remote.map(WorkBlocks::new);
    let mut health = SourceHealth::default();
    let mut history = None;
    let mut history_source = None;
    loop {
        if let ObserverJournal::Channel(client) = &journal
            && let Ok(Some(floor)) = client
                .with_state(|s| s.is_settled().then(|| s.cursor().0))
                .await
        {
            if let Some(owner) = &daemon {
                owner.finish(floor).await;
            }
            break;
        }
        let permit = match &daemon {
            Some(owner) => Some(owner.permit().await),
            None => None,
        };
        let step: Result<()> = match (&journal, &chain) {
            (ObserverJournal::Setup(setup), Some(source)) => {
                let owner = daemon.as_ref().expect("armed setups have a daemon owner");
                let woke = context.current();
                let read = observe_setup(setup, source, None, Some(&mut health), &context);
                match observer_read(&context, woke, read).await {
                    Ok(Some(store)) => {
                        let admission = PaidChannelAdmission::of(store.state());
                        let client = match PaidEndpoint::recover(store, owner.signer.clone()) {
                            Ok(endpoint) => {
                                ClientService::new(context.child("paid_channel"), endpoint)
                            }
                            Err(error) => {
                                owner.fail(&error);
                                break;
                            }
                        };
                        journal = ObserverJournal::Channel(client.observer());
                        owner
                            .state
                            .send_replace(ChannelState::Funded(client, admission, false));
                        continue;
                    }
                    Ok(None) => Ok(()),
                    Err(PaidClientError::SetupEnded(_)) => {
                        match journal.cursor().await {
                            Ok(floor) => owner.finish(floor).await,
                            Err(error) => owner.fail(&error),
                        }
                        break;
                    }
                    Err(error) => Err(error),
                }
            }
            (ObserverJournal::Channel(client), Some(source)) => {
                let step = observe_client(
                    client,
                    &descriptor,
                    source,
                    &mut health,
                    (&mut history, &mut history_source),
                    Some(&config),
                    &context,
                    close_at,
                )
                .await;
                if let Ok((admission, floor)) = client
                    .with_state(|s| (PaidChannelAdmission::of(s), s.cursor().0))
                    .await
                {
                    if admission == PaidChannelAdmission::Settled {
                        if let Some(owner) = &daemon {
                            owner.finish(floor).await;
                        }
                        break;
                    }
                    if let Some(owner) = &daemon {
                        owner.publish(client, admission).await;
                    }
                }
                step
            }
            (_, None) => Ok(()),
        };
        if let Err(error) = &step {
            if let ObserverJournal::Channel(client) = &journal {
                let _ = client.suspend().await;
            }
            tracing::debug!(%error, "paid client observation unavailable");
        }
        if chain.is_none() || step.is_err() {
            let cursor = match journal.cursor().await {
                Ok(cursor) => cursor,
                Err(error) => {
                    if let Some(owner) = &daemon {
                        owner.fail(&error);
                    }
                    break;
                }
            };
            let deadline = context.current() + OBSERVATION_MAX_AGE;
            let verified = chain
                .as_ref()
                .map_or(0, |chain| chain.client().verified_height());
            let floor = health.reconnect_floor(cursor).max(verified);
            match observation_source(&mut config, &context, deadline, floor).await {
                Ok(next) => {
                    let first = chain.is_none();
                    blocks = Some(next.watch_finalized());
                    chain = Some(WorkBlocks::new(next).with_min_height(floor));
                    if first {
                        continue;
                    }
                }
                Err(error) => tracing::debug!(%error, "waiting for a verified remote chain source"),
            }
        }
        drop(permit);
        // Poll before the last locally observed advance ages out.
        let client = match &journal {
            ObserverJournal::Channel(client) => Some(client),
            ObserverJournal::Setup(_) => None,
        };
        let left = match client {
            Some(client) => client.freshness().await.unwrap_or_default(),
            None => Duration::ZERO,
        };
        let poll = OBSERVATION_POLL.min(left / 2).max(OBSERVATION_SETUP_POLL);
        next_wake(&context, blocks.as_mut(), poll, async {
            match client {
                Some(client) => client.defense_requested().await,
                None => std::future::pending().await,
            }
        })
        .await;
    }
}

/// A failed certified read or an aged tip requires a fresh source at the observer's floor.
async fn observation_source(
    config: &mut WorkConfig,
    context: &commonware_runtime::tokio::Context,
    deadline: std::time::SystemTime,
    floor: u64,
) -> std::result::Result<RemoteLightClient, hellas_chain::QueryError> {
    config.chain.rotate_validators();
    crate::client_chain::connect_at(config, context, deadline, floor).await
}

async fn check_payment_window(client: &ClientService, work_id: hellas_auth::Digest) -> Result<()> {
    client
        .with_state(|state| {
            let job = state
                .job_by_id(work_id)
                .ok_or(PaidClientError::MissingState("accepted job disappeared"))?;
            if state.cursor().0
                > state
                    .channel()
                    .deadlines(job.authorization())?
                    .payment
                    .get()
            {
                Err(PaidClientError::PaymentExpired)
            } else {
                Ok(())
            }
        })
        .await?
}

pub(crate) struct OpenIntent<'a> {
    pub(crate) job: Option<Box<crate::job::Job>>,
    pub(crate) allow_funding: bool,
    pub(crate) quote: Option<PaidQuote>,
    pub(crate) channels: Option<&'a Arc<ProviderChannels>>,
    pub(crate) before_open: Option<crate::client_owner::FundingBinding<'a>>,
}

/// The empty content a recovery-only run reads.
pub(crate) fn empty_content() -> (LocalStore, Scope) {
    (
        LocalStore::Memory(hellas_store::content::MemoryStore::new(
            hellas_store::content::Reservations::ram(
                hellas_channel::content::DEFAULT_MAX_STAGING_BYTES,
            ),
        )),
        Scope::Owner,
    )
}

/// Admission mode for session opening. Retained opening cannot fund a channel.
pub enum SessionOpenMode<'a> {
    Any,
    Job(&'a crate::job::Job),
    Retained,
}

impl PaidWorkSession {
    pub(crate) fn managed_channel(&self) -> Option<Arc<observers::ObservedChannel>> {
        match &self.observer {
            Some(SessionObserver::Daemon(channel)) => Some(channel.clone()),
            _ => None,
        }
    }

    pub(crate) async fn admission(&self) -> Result<PaidChannelAdmission> {
        self.with_state(PaidChannelAdmission::of).await
    }

    pub(crate) fn state_key(&self) -> String {
        self.args.config.chain.state_key()
    }

    pub(crate) fn execution_target(&self) -> crate::execution::ExecutionTarget {
        crate::execution::ExecutionTarget {
            network: self.args.config.network(),
            provider: self.args.provider,
        }
    }

    /// Opens a session, admitting `mode`'s job against the actual quote before
    /// any fresh owner funding.
    ///
    /// The admission mode is an argument rather than a default: whether a call
    /// may allocate funding belongs at the call site, not hidden in a wrapper.
    /// Boxed rather than an `async fn`: the opener is reached from deep inside a
    /// caller's future, and its state must not be composed inline there.
    pub fn open(
        args: PaidWorkOptions,
        endpoint: Endpoint,
        settlement_key: Secp256k1Signer,
        owner: Arc<ClientOwner>,
        mode: SessionOpenMode<'_>,
        funding: SessionFundingOptions,
    ) -> impl Future<Output = Result<Self>> {
        let (job, allow_funding) = match mode {
            SessionOpenMode::Any => (None, true),
            SessionOpenMode::Job(job) => (Some(Box::new(job.clone())), true),
            SessionOpenMode::Retained => (None, false),
        };
        Self::open_inner(
            args,
            endpoint,
            settlement_key,
            owner,
            OpenIntent {
                job,
                allow_funding,
                quote: None,
                channels: None,
                before_open: None,
            },
            funding,
            None,
        )
    }

    /// `before_open` runs after selected-policy admission and application
    /// reservation, so a refusal there leaves no signature and no reservation
    /// behind. The earlier of the caller's deadline and the session's
    /// `timeout` (or [`OPEN_TIMEOUT`] without one) is the one deadline of the
    /// whole open: every stage, from source selection to the initial
    /// observation, shares it. Its expiry is what the open was waiting for
    /// when it passed, or [`PaidClientError::Timeout`].
    pub(crate) fn open_inner<'a>(
        args: PaidWorkOptions,
        endpoint: Endpoint,
        settlement_key: Secp256k1Signer,
        owner: Arc<ClientOwner>,
        intent: OpenIntent<'a>,
        funding: SessionFundingOptions,
        caller_deadline: Option<std::time::SystemTime>,
    ) -> futures::future::BoxFuture<'a, Result<Self>> {
        Box::pin(async move {
            let context = args.context.clone();
            let deadline = args.deadline(caller_deadline, OPEN_TIMEOUT);
            let mut open = Deadline::new(deadline);
            let result = within(
                &context,
                Some(deadline),
                "paid open",
                // Boxed: the stages' state is far larger than the wait around it.
                Box::pin(Self::open_stages(
                    args,
                    endpoint,
                    settlement_key,
                    owner,
                    intent,
                    funding,
                    &mut open,
                )),
            )
            .await;
            open.finish(result)
        })
    }

    async fn open_stages(
        mut args: PaidWorkOptions,
        endpoint: Endpoint,
        settlement_key: Secp256k1Signer,
        owner: Arc<ClientOwner>,
        mut intent: OpenIntent<'_>,
        funding: SessionFundingOptions,
        open: &mut Deadline,
    ) -> Result<Self> {
        if let Some(job) = intent.job.as_deref() {
            args.require_job(job)?;
            job.validate_content().await?;
        }

        args.validate()?;
        let context = &*args.context;
        let config = &args.config;
        if owner.chain().as_path() != config.chain.as_path() {
            return Err(PaidClientError::InvalidOptions(
                "funding owner belongs to another chain directory",
            ));
        }
        if owner.delegate() != settlement_key.party_key() {
            return Err(PaidClientError::InvalidOptions(
                "funding delegate differs from the settlement key",
            ));
        }
        let _opening = match intent.channels {
            Some(channels) => Some(channels.opening.lock().await),
            None => None,
        };
        let observed = match intent.channels {
            Some(channels) => channels.current()?,
            None => None,
        };
        let (setup, signed) = if let Some(channel) = observed {
            let signed = channel.signed.clone();
            (SessionSetup::Observed(channel), signed)
        } else {
            let (setup, signed) = intent
                .select_or_fund(&args, &endpoint, &settlement_key, &owner, &funding, open)
                .await?;
            (SessionSetup::Selected(setup), signed)
        };
        signed.check()?;
        let policy = signed.offer().policy.clone();
        offer::check_offer(&args, &policy, signed.offer().proposal.terms())?;
        if let Some(job) = intent.job.as_deref() {
            job.check_policy(&policy)?;
        }
        check_client_party(&signed.offer().proposal, owner.principal(), &settlement_key)?;
        let setup_id = signed.offer().proposal.setup_id();
        // Fresh and retained offers alike must name the addressed enrollment.
        let trust = args.trust();
        trust.verify_enrollment(&signed.offer().provider)?;
        let provider_assurance = signed
            .offer()
            .provider
            .genesis
            .statement
            .root_kind
            .assurance();
        if let Some(bind) = intent.before_open.take() {
            bind()?;
        }
        let dialer = Arc::new(ProviderDialer::new(
            args.provider.node,
            args.provider_addrs.clone(),
            endpoint,
            trust,
            args.context.clone(),
        ));
        let bundle = &signed.offer().proposal;

        dialer.require_producer(hellas_auth::PublicKey::Secp256k1(
            bundle
                .parties()
                .get(hellas_kernel::Side::B)
                .signer()
                .to_bytes(),
        ))?;
        let attached = |client, channel: Arc<observers::ObservedChannel>| Self {
            provider_assurance,
            args: args.clone(),
            descriptor: channel.descriptor.clone(),
            setup_id,
            policy: policy.clone(),
            dialer: Arc::clone(&dialer),
            client,
            observer: Some(SessionObserver::Daemon(channel)),
            needs_recovery: true,
        };
        let selected = match setup {
            SessionSetup::Observed(channel) => {
                drop(_opening);
                owner.claim(args.provider.node, bundle.funding()).await?;
                let client = channel.attach(context, &dialer).await?;
                return Ok(attached(client, channel));
            }
            SessionSetup::Selected(setup) => setup,
        };
        let SelectedSetup {
            mut store,
            remote,
            chain,
        } = *selected;
        store.set_content_store(args.content.clone());
        let mut setup = SetupEndpoint::new(
            store,
            settlement_key.clone(),
            PaymentAdmission::Proposes(Box::new(policy.clone())),
        );
        if setup.state().revision().is_none() {
            setup
                .import_offer(*args.provider.node.as_bytes(), signed.clone())
                .await?;
        }
        owner.claim(args.provider.node, bundle.funding()).await?;
        if setup.state().revision() == Some(1) {
            propose_client_payment(&mut setup, owner.principal(), &settlement_key).await?;
        } else {
            check_client_party(bundle, owner.principal(), &settlement_key)?;
        }
        let revision = setup.state().revision();
        if let Some(channels) = intent.channels {
            let descriptor = setup
                .state()
                .close_descriptor()
                .cloned()
                .ok_or(PaidClientError::MissingState("signed channel descriptor"))?;
            let channel = channels.start(
                context,
                ChannelState::Armed(SetupService::new(setup)),
                descriptor,
                signed,
                config,
                &settlement_key,
                Some(remote),
            );
            drop(_opening);
            let client = channel.attach(context, &dialer).await?;
            return Ok(attached(client, channel));
        }
        let setup_service = SetupService::new(setup);
        if revision == Some(2) {
            exchange_setup(context, &dialer, &setup_service).await?;
        }
        if setup_service.state().await?.revision() != Some(3) {
            return Err(PaidClientError::MissingState(
                "countersigned setup revision",
            ));
        }
        let (client, descriptor, observer) = observe_standalone(
            &setup_service,
            &policy,
            chain,
            remote,
            &args,
            settlement_key,
            open,
        )
        .await?;
        // No suspension between giving the observer ownership and returning it.
        Ok(Self {
            provider_assurance,
            args,
            descriptor,
            setup_id,
            policy,
            dialer,
            client,
            observer: Some(SessionObserver::Owned(observer)),
            needs_recovery: true,
        })
    }

    pub(crate) fn context(&self) -> &Arc<commonware_runtime::tokio::Context> {
        &self.args.context
    }

    /// Identifies this channel's retained setup for settlement recovery.
    pub const fn setup_id(&self) -> SetupId {
        self.setup_id
    }

    /// After draining jobs, join a standalone observer and release its journal.
    /// Daemon sessions borrow the journal from their channel observer.
    pub async fn shutdown(&mut self) {
        if self.managed_channel().is_some() {
            return;
        }
        if let Some(SessionObserver::Owned(observer)) = self.observer.take() {
            observer.abort();
            let _ = observer.await;
        }
        // The observer can no longer renew readiness after suspension.
        let _ = self.client.observer().suspend().await;
        if let Err(error) = self.client.close().await {
            tracing::warn!(%error, "paid client journal did not close cleanly");
        }
    }

    pub fn worker(&self) -> hellas_channel::work::WorkService {
        self.client.worker()
    }

    /// Identifies the funded channel and its admitted execution policy.
    pub fn descriptor(&self) -> &WorkChannelDescriptor {
        &self.descriptor
    }

    /// Finish an existing verified payment obligation only. This path never
    /// proposes work, uploads input, or invokes the provider's backend.
    pub(crate) async fn recover_verified_payment(
        &mut self,
        work: hellas_auth::Digest,
    ) -> Result<bool> {
        let payable = self
            .client
            .with_state(|state| {
                !state.is_closing()
                    && state.job_by_id(work).is_some_and(|job| {
                        job.phase() == hellas_channel::work_store::JobPhase::Verified
                            && job.result().is_some_and(|(result, _)| {
                                result.outcome
                                    == hellas_channel::model::work::WorkResultOutcome::Finished
                            })
                    })
            })
            .await?;
        if !payable {
            return Ok(false);
        }
        pay_on(&self.dialer, &mut self.client, work).await?;
        Ok(true)
    }

    pub(crate) async fn propose_job(
        &mut self,
        job: &crate::job::Job,
        signer: &hellas_auth::ProducerSigningKey,
        proposed: &Arc<AtomicBool>,
        purchase: Option<&mut crate::transact::Purchase>,
    ) -> std::result::Result<PaidDelivery, crate::transact::TransactError> {
        if let Some(purchase) = purchase.as_deref() {
            purchase.ensure_chain(self)?;
        }
        let quoted = self.descriptor.fixed_price();
        if quoted != job.price() {
            return Err(crate::transact::TransactError::Price {
                quoted,
                requested: job.price(),
            });
        }
        let (nonce, prepared) =
            crate::transact::prepare(self, job, signer, false, purchase.as_deref()).await?;
        if let Some(purchase) = purchase {
            purchase.begin(
                self.descriptor.channel().id(),
                self.setup_id,
                nonce,
                prepared.request.commitment()?.digest(),
            )?;
        }
        check_request(
            &self.policy,
            &prepared,
            self.provider_assurance,
            hellas_auth::PublicKey::Secp256k1(
                self.descriptor
                    .channel()
                    .signer(hellas_kernel::Side::A)
                    .to_bytes(),
            ),
        )?;
        let ready = fresh_readiness(&self.args, &self.client).await?;
        self.needs_recovery = true;
        Ok(propose_paid_job(
            self.setup_id,
            prepared,
            &job.content(),
            &self.dialer,
            &self.args,
            &mut self.client,
            &ready,
            JobLookup::New,
            Some(proposed),
            job.source_hints(),
        )
        .await?)
    }

    pub(crate) fn check_job_trust(&self, job: &crate::job::Job) -> Result<()> {
        let (assurance, policy) =
            job.required_trust(self.args.assurance, &self.args.apple_policy)?;
        if assurance > self.provider_assurance || policy != self.args.apple_policy {
            return Err(PaidClientError::InvalidOptions(
                "reopen the session with the job's Apple requirements",
            ));
        }
        Ok(())
    }

    pub(crate) fn assurance(&self) -> hellas_rpc::Assurance {
        self.provider_assurance
    }

    pub(crate) async fn pay(&mut self, mut result: PaidWorkResult) -> Result<PaidWorkResult> {
        if result.payable {
            result.credited_cumulative =
                pay_on(&self.dialer, &mut self.client, result.work_id).await?;
        }
        Ok(result)
    }

    /// Reads local journal state under a short lock.
    pub async fn with_state<R>(
        &self,
        read: impl FnOnce(&hellas_channel::work_store::Channel) -> R,
    ) -> Result<R> {
        Ok(self.client.with_state(read).await?)
    }

    /// True after reopening a journal or an interrupted request.
    pub fn needs_recovery(&self) -> bool {
        self.needs_recovery
    }

    /// Runs a request and pays only after verifying its complete result.
    /// With `recover`, resume payable journaled work first and admit this as a new
    /// job; otherwise reuse a still-active job matching the input. `None` only
    /// performs recovery. Prefixes are authenticated before incremental delivery.
    pub async fn run(
        &mut self,
        prepared: Option<PreparedInvocation>,
        content: &(LocalStore, Scope),
        recover: bool,
        progress: Option<hellas_channel::work::PaidProgress>,
    ) -> Result<Option<PaidWorkResult>> {
        let hints = Default::default();
        self.run_prepared(
            prepared.map(|input| (input, &hints)),
            content,
            recover,
            progress,
            None,
            None,
            None,
        )
        .await
    }

    /// Like `run`, also marking `proposed` before a proposal can leave the process,
    /// and reporting the provider's acceptance of `prepared` to `accepted`.
    /// A caller using cancellation must continue payment/recovery once it is set.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_prepared(
        &mut self,
        prepared: Option<(PreparedInvocation, &hellas_store::content::SourceHints)>,
        content: &(LocalStore, Scope),
        recover: bool,
        progress: Option<hellas_channel::work::PaidProgress>,
        accepted: Option<crate::transact::Accepted>,
        proposed: Option<&Arc<AtomicBool>>,
        purchase: Option<&mut crate::transact::Purchase>,
    ) -> Result<Option<PaidWorkResult>> {
        let Self {
            provider_assurance,
            args,
            descriptor,
            setup_id,
            policy,
            dialer,
            client,
            needs_recovery,
            ..
        } = self;
        if let Some((prepared, _)) = prepared.as_ref() {
            check_request(
                policy,
                prepared,
                *provider_assurance,
                hellas_auth::PublicKey::Secp256k1(
                    descriptor
                        .channel()
                        .signer(hellas_kernel::Side::A)
                        .to_bytes(),
                ),
            )?;
        }
        // A fresh job still depends on the provider seeing the preceding
        // certificate. Repair its acknowledgement even without active-job replay.
        if client.with_state(|state| state.is_closing()).await? {
            return if prepared.is_none() {
                Ok(None)
            } else {
                Err(hellas_channel::work::EndpointError::NotAdmitting.into())
            };
        }
        if *needs_recovery
            && let Some(work_id) = client
                .with_state(|state| {
                    state
                        .last_payment(state.side())
                        .map(|payment| payment.work_id)
                })
                .await?
        {
            // A lost acknowledgement never requires fresh admission: these
            // exact certificate bytes are already durable on the client.
            pay_on(dialer, client, work_id).await?;
        }
        let ready = fresh_readiness(args, client).await?;
        if recover && *needs_recovery {
            enum RecoveredJob {
                /// The result was delivered, verified and committed before the
                /// restart; only its payment is outstanding, and settling it
                /// needs none of the payload a Fetch journal strips.
                Delivered(hellas_auth::Digest),
                Failed(hellas_auth::Digest, hellas_auth::Digest),
                /// No payload and no result: the job can neither execute nor
                /// settle. Its evidence is retained until the payment deadline
                /// filters it out, without blocking every later request.
                Unrecoverable(hellas_auth::Digest),
                Replay(
                    hellas_auth::Digest,
                    hellas_channel::work_store::JobPhase,
                    Box<PreparedInvocation>,
                ),
            }
            let mut expired = Vec::new();
            let pending = client
                .with_state(|state| {
                    state
                        .jobs_paid_by(state.side())
                        .filter(|job| {
                            // The journal forbids signing payment after this height.
                            // Keep the evidence, but do not let an unpayable old job
                            // prevent this channel from serving a new request. Retained
                            // certificates are re-sent separately above.
                            let failed = job.result().is_some_and(|(result, _)| {
                                result.outcome
                                    == hellas_channel::model::work::WorkResultOutcome::Failed
                            });
                            let deadline = state
                                .channel()
                                .deadlines(job.authorization())
                                .map(|d| d.payment.get());
                            let payable = deadline
                                .as_ref()
                                .is_ok_and(|pending| *pending >= state.cursor().0);
                            if !payable && !failed {
                                expired.push((job.work_id(), deadline));
                            }
                            failed || payable
                        })
                        .map(|job| job.work_id())
                        .collect::<Vec<_>>()
                })
                .await?;
            for (work, deadline) in expired {
                tracing::info!(
                    work_id = %hex::encode(work.as_bytes()),
                    payment_deadline = ?deadline,
                    "retaining expired unpaid job without retrying execution",
                );
            }
            for work in pending {
                let recovered = {
                    let mut endpoint = client.client().await?;
                    let settled = endpoint.state().job_by_id(work).is_some_and(|job| {
                        job.phase() == hellas_channel::work_store::JobPhase::Verified
                            || job.result().is_some_and(|(result, _)| {
                                result.outcome
                                    == hellas_channel::model::work::WorkResultOutcome::Failed
                            })
                    });
                    if !settled {
                        endpoint.load_retained_input(work).await?;
                    }
                    let job = endpoint
                        .state()
                        .job_by_id(work)
                        .ok_or(PaidClientError::MissingState("recovered job"))?;
                    (|job: &hellas_channel::work_store::JobState| {
                        if let Some((result, _)) = job.result()
                            && result.outcome
                                == hellas_channel::model::work::WorkResultOutcome::Failed
                        {
                            return Ok(RecoveredJob::Failed(
                                job.work_id(),
                                result.transcript_content.id,
                            ));
                        }
                        // Fetch journals retain accounting only. A restart cannot
                        // reconstruct a lost request or authorize another
                        // execution, but an already delivered result still
                        // settles: signing payment needs no payload.
                        if job.prepared_input().is_empty()
                            || job.phase() == hellas_channel::work_store::JobPhase::Verified
                        {
                            return Ok(
                                if job.phase() == hellas_channel::work_store::JobPhase::Verified {
                                    RecoveredJob::Delivered(job.work_id())
                                } else {
                                    RecoveredJob::Unrecoverable(job.work_id())
                                },
                            );
                        }
                        PreparedInvocation::from_canonical_bytes(
                            job.prepared_input(),
                            hellas_channel::content::MAX_CONTENT_BYTES,
                        )
                        .map(|input| {
                            RecoveredJob::Replay(job.work_id(), job.phase(), Box::new(input))
                        })
                        .map_err(PaidClientError::from)
                    })(job)?
                };
                let (work_id, phase, pending) = match recovered {
                    RecoveredJob::Failed(work_id, evidence) => {
                        client.client().await?.rejected(work_id, evidence).await?;
                        continue;
                    }
                    RecoveredJob::Delivered(work_id) => {
                        pay_on(dialer, client, work_id).await?;
                        continue;
                    }
                    RecoveredJob::Unrecoverable(work_id) => {
                        tracing::warn!(
                            %work_id,
                            "retaining an unpaid job whose request payload is lost; \
                             it can neither execute nor settle before its payment deadline"
                        );
                        continue;
                    }
                    RecoveredJob::Replay(work_id, phase, input) => (work_id, phase, *input),
                };
                // A retained half-signed job resumes from its own durable
                // closure. Missing content is unresolved, never an empty
                // program: uploading a fabricated root would sign for work
                // this process cannot produce.
                let retained_upload = phase == hellas_channel::work_store::JobPhase::HalfSigned
                    && client
                        .with_state(|state| {
                            state
                                .job_by_id(work_id)
                                .is_some_and(|job| job.authorization().retention.should_retain())
                        })
                        .await?;
                let job_content = if retained_upload {
                    let content = client.client().await?.retained_content(work_id)?;
                    match content {
                        Some(content) => content,
                        None => {
                            tracing::warn!(
                                %work_id,
                                "retaining an unpaid job whose upload never completed; \
                                 it is unresolved rather than an empty program"
                            );
                            continue;
                        }
                    }
                } else {
                    content.clone()
                };
                check_request(
                    policy,
                    &pending,
                    *provider_assurance,
                    hellas_auth::PublicKey::Secp256k1(
                        descriptor
                            .channel()
                            .signer(hellas_kernel::Side::A)
                            .to_bytes(),
                    ),
                )?;
                let result = execute_paid_job(
                    *setup_id,
                    pending,
                    &job_content,
                    &Default::default(),
                    dialer,
                    args,
                    client,
                    &ready,
                    None,
                    None,
                    JobLookup::Retained(work_id),
                    None,
                    None,
                )
                .await;
                if let Err(error) = &result
                    && ((phase == hellas_channel::work_store::JobPhase::HalfSigned
                        && matches!(
                            error,
                            PaidClientError::Propose(hellas_channel::work::ProposeError::Refused {
                                refusal,
                                ..
                            }) if !refusal.is_retryable()
                        ))
                        || permanently_refused_delivery(error))
                {
                    // Keep the signed evidence without deciding that an unpaid
                    // job was paid or cancelled. A permanent provider refusal
                    // cannot be repaired by blocking every later request here.
                    tracing::info!(%work_id, %error, "retaining an unpaid job refused by the provider");
                    continue;
                }
                if !matches!(&result, Err(PaidClientError::InvocationFailed { .. })) {
                    result?;
                }
            }
        }
        // Keep recovery armed across any error or cancellation after acceptance.
        // A caller that declined recovery keeps the flag for a later run.
        if prepared.is_some() {
            *needs_recovery = true;
        }
        let result = match prepared {
            Some((prepared, hints)) => {
                let ready = fresh_readiness(args, client).await?;
                execute_paid_job(
                    *setup_id,
                    prepared,
                    content,
                    hints,
                    dialer,
                    args,
                    client,
                    &ready,
                    progress.as_ref(),
                    accepted.as_ref(),
                    if recover {
                        JobLookup::New
                    } else {
                        JobLookup::PreparedInput
                    },
                    proposed,
                    purchase,
                )
                .await
                .map(Some)
            }
            None => Ok(None),
        };
        if (recover && result.is_ok())
            || matches!(
                &result,
                Ok(Some(_)) | Err(PaidClientError::InvocationFailed { .. })
            )
        {
            *needs_recovery = client
                .with_state(|state| {
                    state.jobs_paid_by(state.side()).any(|job| {
                        job.result().is_some_and(|(result, _)| {
                            result.outcome == hellas_channel::model::work::WorkResultOutcome::Failed
                        }) || (state
                            .channel()
                            .deadlines(job.authorization())
                            .is_ok_and(|d| d.payment.get() >= state.cursor().0)
                            && (!job.prepared_input().is_empty()
                                || job.result().is_some()
                                || state.retained_roots().contains_key(&job.work_id())))
                    })
                })
                .await?;
        }
        result
    }
}

fn permanently_refused_delivery(error: &PaidClientError) -> bool {
    use hellas_channel::work::DeliverError;
    use hellas_client::work::CollectResultError;
    let delivery = match error {
        PaidClientError::Deliver(error)
        | PaidClientError::Collect(CollectResultError::Deliver(error)) => Some(error),
        _ => None,
    };
    matches!(delivery, Some(DeliverError::Refused { refusal, .. }) if !refusal.is_retryable())
}

/// One exchange; an ambiguous proposal or certificate is recovered when the
/// session next opens, before any new work is admitted.
async fn propose_on(
    dialer: &ProviderDialer,
    client: &mut ClientService,
    proposal: &JobProposal,
    content: &(LocalStore, Scope),
    retained: Option<hellas_auth::Digest>,
    hints: &hellas_store::content::SourceHints,
    proposed: Option<&Arc<AtomicBool>>,
) -> Result<hellas_auth::Digest> {
    let transport = dialer.work().await?;
    Ok(match retained {
        Some(work_id) => {
            if let Some(proposed) = proposed {
                proposed.store(true, Ordering::Release);
            }
            resume_work_proposal(transport, client, work_id, content, hints).await?
        }
        None => {
            propose_work(
                transport,
                client,
                proposal,
                content,
                hints,
                proposed.cloned(),
            )
            .await?
        }
    })
}

async fn pay_on(
    dialer: &ProviderDialer,
    client: &mut ClientService,
    work_id: hellas_auth::Digest,
) -> Result<u64> {
    Ok(pay_for_result(dialer.work().await?, client, work_id).await?)
}

enum JobLookup {
    Retained(hellas_auth::Digest),
    PreparedInput,
    New,
}

#[allow(clippy::too_many_arguments)]
async fn execute_paid_job(
    setup_id: SetupId,
    prepared: PreparedInvocation,
    content: &(LocalStore, Scope),
    hints: &hellas_store::content::SourceHints,
    dialer: &Arc<ProviderDialer>,
    args: &PaidWorkOptions,
    client: &mut ClientService,
    ready: &hellas_channel::model::setup::ReadyChannel,
    progress: Option<&hellas_channel::work::PaidProgress>,
    accepted: Option<&crate::transact::Accepted>,
    lookup: JobLookup,
    proposed: Option<&Arc<AtomicBool>>,
    purchase: Option<&mut crate::transact::Purchase>,
) -> Result<PaidWorkResult> {
    let delivery = propose_paid_job(
        setup_id, prepared, content, dialer, args, client, ready, lookup, proposed, hints,
    )
    .await?;
    let mut purchase = purchase;
    let mut result = delivery
        .collect(progress, accepted, None, purchase.as_deref_mut())
        .await?;
    if result.payable {
        result.credited_cumulative = pay_on(dialer, client, result.work_id).await?;
        if let Some(purchase) = purchase {
            purchase.paid(result.work_id)?;
        }
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
async fn propose_paid_job(
    setup_id: SetupId,
    prepared: PreparedInvocation,
    content: &(LocalStore, Scope),
    dialer: &Arc<ProviderDialer>,
    args: &PaidWorkOptions,
    client: &mut ClientService,
    ready: &hellas_channel::model::setup::ReadyChannel,
    lookup: JobLookup,
    proposed: Option<&Arc<AtomicBool>>,
    hints: &hellas_store::content::SourceHints,
) -> Result<PaidDelivery> {
    let prepared_bytes = prepared.canonical_bytes()?;
    let current = client.with_state(|state| state.cursor().0).await?;
    let proposal = JobProposal {
        prepared_input: prepared,
    };
    let existing = client
        .with_state(|state| {
            state
                .jobs_paid_by(state.side())
                .filter(|job| match &lookup {
                    JobLookup::Retained(work_id) => job.work_id() == *work_id,
                    JobLookup::New => false,
                    JobLookup::PreparedInput => {
                        job.authorization().input_content
                            == work_content(hellas_rpc::ContentRef::for_bytes(&prepared_bytes))
                            && state
                                .channel()
                                .deadlines(job.authorization())
                                .is_ok_and(|d| {
                                    d.payment.get() >= current
                                        && (job.phase()
                                            != hellas_channel::work_store::JobPhase::HalfSigned
                                            || d.acceptance.get() >= current)
                                })
                    }
                })
                .map(|job| (job.work_id(), job.phase(), *job.authorization()))
                .collect::<Vec<_>>()
        })
        .await?;
    if existing.len() > 1 {
        return Err(PaidClientError::AmbiguousRecovery);
    }
    if !existing.is_empty()
        && let Some(proposed) = proposed
    {
        proposed.store(true, Ordering::Release);
    }
    if let Some((work_id, _, _)) = existing.first() {
        client
            .restore_input(*work_id, ready, &proposal.prepared_input)
            .await?;
        tracing::debug!(%work_id, "retained job input restored");
    }
    let (work_id, collected) = match existing.first().copied() {
        Some((work_id, hellas_channel::work_store::JobPhase::HalfSigned, _)) => (
            propose_on(
                dialer,
                client,
                &proposal,
                content,
                Some(work_id),
                hints,
                proposed,
            )
            .await?,
            None,
        ),
        Some((work_id, hellas_channel::work_store::JobPhase::Ready, _))
        | Some((work_id, hellas_channel::work_store::JobPhase::Verified, _)) => {
            let mut endpoint = client.client().await?;
            endpoint
                .load_retained_transcript(work_id, &proposal.prepared_input)
                .await?;
            let retained = endpoint
                .state()
                .job_by_id(work_id)
                .filter(|job| !job.transcript().is_empty())
                .map(|job| job.transcript.to_vec());
            (work_id, retained)
        }
        Some((work_id, _, _)) => (work_id, None),
        None => (
            propose_on(dialer, client, &proposal, content, None, hints, proposed).await?,
            None,
        ),
    };
    let acceptance_signature = client
        .with_state(|state| {
            state
                .job_by_id(work_id)
                .and_then(|job| job.provider_signature())
        })
        .await?
        .ok_or(PaidClientError::MissingState("accepted work signature"))?;
    Ok(PaidDelivery {
        setup_id,
        client: client.clone(),
        dialer: dialer.clone(),
        chain_config: args.config.clone(),
        context: args.context.clone(),
        ready: ready.clone(),
        prepared: proposal.prepared_input,
        work_id,
        acceptance_signature,
        collected,
    })
}

pub(crate) struct PaidDelivery {
    setup_id: SetupId,
    client: ClientService,
    dialer: Arc<ProviderDialer>,
    chain_config: WorkConfig,
    /// Times the violation filing that can follow a refused delivery.
    context: Arc<commonware_runtime::tokio::Context>,
    ready: hellas_channel::model::setup::ReadyChannel,
    prepared: PreparedInvocation,
    work_id: hellas_auth::Digest,
    acceptance_signature: hellas_kernel::Sig,
    collected: Option<Vec<u8>>,
}
impl PaidDelivery {
    pub(crate) async fn collect(
        self,
        progress: Option<&hellas_channel::work::PaidProgress>,
        accepted: Option<&crate::transact::Accepted>,
        observe: Option<&crate::execution::VerifiedExecution>,
        mut purchase: Option<&mut crate::transact::Purchase>,
    ) -> Result<PaidWorkResult> {
        let Self {
            setup_id,
            mut client,
            dialer,
            chain_config,
            context,
            ready,
            prepared,
            work_id,
            acceptance_signature,
            collected,
        } = self;
        let client = &mut client;
        let ready = &ready;
        if let Some(purchase) = purchase.as_deref_mut() {
            client
                .with_state(|state| purchase.accepted_work(state))
                .await??;
        }
        if let Some(accepted) = accepted {
            accepted(hellas_rpc::provenance::ExecutionProvenance {
                commitment_id: *work_id.as_bytes(),
                provider: hellas_auth::PublicKey::Secp256k1(
                    ready.channel().signer(hellas_kernel::Side::B).to_bytes(),
                ),
            });
        }
        let transcript = if let Some(transcript) = collected {
            transcript
        } else {
            let delivery = hellas_channel::work::fetch_result_stream(
                dialer.work().await?,
                client,
                ready,
                work_id,
                |event| {
                    if let Some(progress) = progress {
                        progress(event.clone()).map_err(|error| {
                            hellas_channel::model::work::PaidWorkError::Transcript(
                                error.to_string(),
                            )
                        })?;
                    }
                    Ok(())
                },
            )
            .await;
            if ready.channel().payment_terms().side[hellas_kernel::Side::B.index()]
                .penalty
                .violation
                > 0
                && let Err(error) = file_retained_violation(
                    &context,
                    client,
                    &chain_config,
                    ready.channel(),
                    work_id,
                )
                .await
            {
                tracing::warn!(%work_id, %error, "paid violation evidence remains available for filing");
            }
            let delivery = delivery?;
            check_payment_window(client, work_id).await?;
            delivery.transcript.to_vec()
        };
        let policy = ready.invocation_policy();
        let selection = client
            .with_state(|state| state.job_by_id(work_id).map(|job| job.selection))
            .await?
            .ok_or(PaidClientError::MissingState("accepted job"))?;
        let facts = match selection {
            Some(selected) => policy.accepted_fetch(&prepared, selected)?,
            None => policy.admit(
                &prepared,
                &hellas_auth::PublicKey::Secp256k1(
                    ready.channel().signer(hellas_kernel::Side::A).to_bytes(),
                ),
            )?,
        };
        let verified = verify_transcript(
            &prepared,
            policy,
            facts,
            &hellas_auth::PublicKey::Secp256k1(
                ready.channel().signer(hellas_kernel::Side::B).to_bytes(),
            ),
            &transcript,
        )?;
        if let Some(observe) = observe {
            observe(policy, facts, &verified.output);
        }
        let output = verified.output;
        // The journal checked the signed result against this transcript, so
        // its outcome is the classifier's payment decision.
        let (payable, job_price) = client
            .with_state(|state| {
                let job = state.job_by_id(work_id)?;
                let (result, _) = job.result()?;
                Some((
                    result.outcome == hellas_channel::model::work::WorkResultOutcome::Finished,
                    job.authorization().price,
                ))
            })
            .await?
            .ok_or(PaidClientError::MissingState("delivered result"))?;
        if payable {
            client.client().await?.verified(work_id, &prepared).await?;
        } else {
            client
                .client()
                .await?
                .rejected(work_id, verified.transcript.id().digest())
                .await?;
            if let Some(purchase) = purchase {
                purchase.unpaid(work_id)?;
            }
            if let hellas_rpc::protocol::invocation::output::Outcome::Failed(reason) =
                output.outcome
            {
                return Err(PaidClientError::InvocationFailed { work_id, reason });
            }
        }
        Ok(PaidWorkResult {
            setup_id,
            edge: ready.channel().edge(),
            channel_id: ready.channel().id(),
            work_id,
            acceptance_signature,
            job_price,
            credited_cumulative: 0,
            payable,
            transcript,
            output,
            provider_key: hellas_auth::PublicKey::Secp256k1(
                ready.channel().signer(hellas_kernel::Side::B).to_bytes(),
            ),
            input: prepared.request.input_commitment()?,
        })
    }
}

async fn file_retained_violation(
    context: &commonware_runtime::tokio::Context,
    client: &ClientService,
    config: &WorkConfig,
    channel: &hellas_channel::model::work::PaidChannel,
    work_id: hellas_auth::Digest,
) -> Result<()> {
    let floor = client
        .with_state(|state| {
            let (height, _) = state.cursor();
            let eligible = state
                .violation(hellas_kernel::Side::B)
                .is_some_and(|evidence| evidence.first.result.work_id == work_id);
            eligible.then_some(height)
        })
        .await?;
    let Some(floor) = floor else {
        return Ok(());
    };
    let deadline = context.current() + OBSERVATION_MAX_AGE;
    within(context, Some(deadline), "violation filing", async {
        let remote = crate::client_chain::connect_at(config, context, deadline, floor).await?;
        let chain = WorkBlocks::new(remote).with_min_height(floor);
        let snapshot = settlement::channel_read(&chain, channel).await?;
        submit_retained_violation(client, &snapshot.observed_channel(), &chain).await
    })
    .await
}

async fn submit_retained_violation(
    client: &ClientService,
    observed: &hellas_channel::model::setup::ObservedChannel<'_>,
    sink: &impl hellas_channel::work_close::TxSink,
) -> Result<()> {
    use hellas_channel::work_close::{BlockSourceError, CatchUpError};
    use hellas_rpc::SubmitTxOutcome;

    let tx = client
        .with_state(|state| {
            if observed.height < state.cursor().0 {
                return None;
            }
            hellas_channel::work_close::due_violation(state, observed, hellas_kernel::Side::B)
        })
        .await?;
    if let Some(tx) = tx {
        let outcome = sink.submit(tx).await.map_err(CatchUpError::from)?;
        if matches!(
            outcome,
            SubmitTxOutcome::Full | SubmitTxOutcome::ValidationRejected
        ) {
            return Err(CatchUpError::from(BlockSourceError::new(outcome.to_string())).into());
        }
    }
    Ok(())
}

fn verify_transcript(
    prepared: &PreparedInvocation,
    policy: &hellas_rpc::protocol::invocation::InvocationPolicy,
    facts: hellas_rpc::protocol::invocation::AdmissionFacts,
    provider: &hellas_auth::PublicKey,
    transcript: &[u8],
) -> Result<hellas_rpc::protocol::invocation::VerifiedOutput> {
    let events =
        hellas_channel::model::work::decode_transcript(transcript, facts.max_spool_bytes as usize)?;
    Ok(prepared.verify_admitted_output(policy, facts, provider, &events)?)
}

pub(crate) fn check_request(
    policy: &ProviderChannelPolicy,
    prepared: &PreparedInvocation,
    provider_assurance: hellas_rpc::Assurance,
    caller: hellas_auth::PublicKey,
) -> Result<()> {
    if prepared.request.assurance > provider_assurance {
        return Err(PaidClientError::InputMismatch(
            "input requires stronger assurance than the provider supplies",
        ));
    }
    policy.invocation_policy.admit(prepared, &caller)?;
    Ok(())
}

struct SelectedSetup {
    store: SetupStore,
    remote: RemoteLightClient,
    chain: WorkBlocks<RemoteLightClient>,
}

enum SessionSetup {
    Observed(Arc<observers::ObservedChannel>),
    Selected(Box<SelectedSetup>),
}

impl OpenIntent<'_> {
    // The funding and setup futures carry kernel witnesses. Allocate each stage
    // outside the session opener's poll frame, including for standalone clients.
    fn select_or_fund<'a>(
        &'a mut self,
        args: &'a PaidWorkOptions,
        endpoint: &'a Endpoint,
        settlement_key: &'a Secp256k1Signer,
        owner: &'a Arc<ClientOwner>,
        funding: &'a SessionFundingOptions,
        open: &'a mut Deadline,
    ) -> futures::future::BoxFuture<'a, Result<(Box<SelectedSetup>, SignedPaidOffer)>> {
        Box::pin(async move {
            let config = &args.config;
            let context = &*args.context;
            let journal_root = args.journal_root();
            journal_root
                .durability()
                .create_dir_all(&journal_root)
                .map_err(|source| PaidClientError::JournalDirectory {
                    path: journal_root.clone().into_path_buf(),
                    source,
                })?;
            // Retained journals can already depend on a height a fast validator
            // has not reached. Establish that floor before a source is chosen;
            // recovery reads below it would only be refused by the same guard.
            let setups = offer::RetainedSetups::discover(args).await?;
            setups.retire_settled(args, owner).await?;
            let floor = setups
                .floor()
                .map(|height| height.max(self.channels.map_or(0, |channels| channels.floor())));
            let retained = match floor {
                Some(floor) => {
                    let remote =
                        crate::client_chain::connect_at(config, context, open.at, floor).await?;
                    open.chain = Some(remote.clone());
                    let chain = WorkBlocks::new(remote.clone()).with_min_height(floor);
                    setups
                        .select(&chain)
                        .await?
                        .map(|(store, offer)| (remote, store, offer))
                }
                None => None,
            };
            let (remote, store, signed) = match retained {
                Some(retained) => retained,
                None if !self.allow_funding => {
                    return Err(PaidClientError::NoRetainedChannel);
                }
                None => {
                    // Funding decisions rest on a recent certified tip at or
                    // above the journal floor; the quote's own height is waited
                    // for at each tip below.
                    let (remote, _) = crate::client_chain::connect_recent(
                        config,
                        context,
                        open.at,
                        floor.unwrap_or(0),
                    )
                    .await?;
                    open.chain = Some(remote.clone());
                    // A quote the caller kept is used only if it can still fund a
                    // channel; one of a setup that has since ended, or one past its
                    // horizon, gives way to a fresh quote.
                    let cached = match self.quote.take() {
                        Some(quote) => quote
                            .fundable(args, settlement_key, owner.principal(), &remote, open)
                            .await
                            .ok(),
                        None => None,
                    };
                    let quote = match cached {
                        Some(quote) => quote,
                        None => {
                            let quote = Box::pin(offer::quote(
                                args,
                                endpoint,
                                settlement_key,
                                owner.principal(),
                                Some(&remote),
                                open,
                            ))
                            .await?;
                            quote
                                .fundable(args, settlement_key, owner.principal(), &remote, open)
                                .await?
                        }
                    };
                    if let Some(job) = self.job.as_deref() {
                        job.check_policy(&quote.quote.policy)?;
                    }
                    if let Some(observe) = &funding.on_quote {
                        observe(&quote.quote);
                    }
                    let signed = Box::pin(offer::fund_offer(
                        args,
                        endpoint,
                        settlement_key,
                        owner,
                        &remote,
                        quote,
                        crate::client_owner::FundingControls {
                            approval: funding.approval.as_deref(),
                            before_sign: self.before_open.take(),
                        },
                        open,
                    ))
                    .await?;
                    check_client_party(
                        &signed.offer().proposal,
                        owner.principal(),
                        settlement_key,
                    )?;
                    let store = SetupStore::open(
                        &args.journal_root(),
                        config.network(),
                        signed.offer().proposal.setup_id(),
                        hellas_kernel::Side::A,
                        &Secp256k1Verifier::new(),
                    )
                    .await?;
                    (remote, store, signed)
                }
            };
            let chain = WorkBlocks::new(remote.clone()).with_min_height(floor.unwrap_or(0));
            Ok((
                Box::new(SelectedSetup {
                    store,
                    remote,
                    chain,
                }),
                signed,
            ))
        })
    }
}

fn observe_standalone<'a>(
    setup_service: &'a SetupService,
    policy: &'a ProviderChannelPolicy,
    chain: WorkBlocks<RemoteLightClient>,
    remote: RemoteLightClient,
    args: &'a PaidWorkOptions,
    settlement_key: Secp256k1Signer,
    open: &'a mut Deadline,
) -> futures::future::BoxFuture<
    'a,
    Result<(
        ClientService,
        WorkChannelDescriptor,
        tokio::task::JoinHandle<()>,
    )>,
> {
    Box::pin(async move {
        let config = &args.config;
        let context = &*args.context;
        let deadline = open.at;
        let result = drive_setup(setup_service, policy, &chain, context).await;
        setup_service.close().await;
        let (mounted, descriptor) = result?;
        // A completed setup journal stops at the height that finished the
        // handshake, while the channel journal it mounted keeps advancing.
        // The source chosen for the setup floor can therefore be behind the
        // channel's own cursor by the time the channel is mounted. Reselect
        // at that cursor before the readiness read: a source below it is
        // refused by the journal's own height guard, and waiting for the
        // same fast source to catch up would never mount.
        // Recheck the applied checkpoint on the selected source. Its archive
        // can already contain blocks the executor has yet to apply.
        let channel_floor = mounted.state().cursor().0;
        let applied = crate::client_chain::applied_height(&remote).await;
        let (mut remote, chain) = if !matches!(applied, Ok(height) if height >= channel_floor) {
            let remote = crate::client_chain::connect_at(
                config,
                context,
                deadline,
                channel_floor.max(remote.verified_height()),
            )
            .await?;
            let chain = WorkBlocks::new(remote.clone()).with_min_height(channel_floor);
            (remote, chain)
        } else {
            (remote, chain.with_min_height(channel_floor))
        };
        open.chain = Some(remote.clone());
        let mut blocks = remote.watch_finalized();
        let snapshot = crate::client_chain::read_applied(&mut blocks, || {
            chain.work_channel_snapshot(WorkChannelQuery {
                edge: descriptor.channel().edge(),
                funding: Default::default(),
            })
        })
        .await?;
        let ready = descriptor.check_ready(&snapshot.observed_channel()).ok();
        let initially_ready = ready.is_some();
        let client = ClientService::new(
            args.context.child("paid_channel"),
            PaidEndpoint::recover(mounted, settlement_key)?,
        );
        if snapshot.edge().is_some() {
            client
                .observer()
                .drive()?
                .advance_close(&snapshot.observed_channel(), &chain)
                .await?;
        } else {
            // The observer recovers the Close from the blocks this journal missed.
            client
                .observer()
                .observe_absence(snapshot.query().edge, &snapshot.observed_channel())
                .await?;
        }
        if let Some(ready) = ready {
            // A recovered cursor needs a newer finalized height to renew admission.
            match client.observer().observe_ready(ready).await {
                Ok(()) | Err(hellas_channel::work::EndpointError::ObservationStale) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if initially_ready {
            // Keep initial observation in the opening future. Cancellation must
            // release this journal before a caller can immediately reopen it.
            let mut source_config = config.clone();
            async {
                // Readiness changes only with a read of a newer block, so a
                // read that leaves the channel unready waits for one.
                let mut health = SourceHealth::default();
                let mut history = None;
                let mut history_source = None;
                while client.readiness().await.is_err()
                    && !client.with_state(|state| state.is_closing()).await?
                {
                    let cursor = client.with_state(|state| state.cursor().0).await?;
                    let chain = WorkBlocks::new(remote.clone()).with_min_height(cursor);
                    let observer = client.observer();
                    let observed = observe_client(&observer, &descriptor, &chain, &mut health, (&mut history, &mut history_source), Some(config), context, CloseAt::Horizon).await;
                    if observed.is_ok() && client.readiness().await.is_err() {
                        next_wake(context, Some(&mut blocks), OBSERVATION_POLL, observer.defense_requested()).await;
                    }
                    if let Err(error) = observed {
                        observer.suspend().await?;
                        tracing::debug!(%error, "paid client observation unavailable");
                        match observation_source(
                            &mut source_config, context, deadline, health.reconnect_floor(cursor).max(remote.verified_height()),
                        ).await {
                            Ok(next) => {
                                blocks = next.watch_finalized();
                                open.chain = Some(next.clone());
                                remote = next;
                            }
                            Err(error) => tracing::debug!(%error, "waiting for a verified remote chain source"),
                        }
                    }
                }
                Ok::<_, PaidClientError>(())
            }
            .await?;
        }
        let observer = tokio::spawn(run_observer(
            args.context.child("paid_observer"),
            ObserverJournal::Channel(client.observer()),
            descriptor.clone(),
            config.clone(),
            Some(remote),
            None,
        ));
        Ok((client, descriptor, observer))
    })
}

async fn drive_setup(
    setup: &SetupService,
    policy: &ProviderChannelPolicy,
    chain: &WorkBlocks<RemoteLightClient>,
    context: &commonware_runtime::tokio::Context,
) -> Result<(
    hellas_channel::work_store::ChannelStore,
    WorkChannelDescriptor,
)> {
    let mut blocks = chain.client().finalized_blocks().await?;
    loop {
        if let Some(store) = observe_setup(setup, chain, Some(&mut blocks), None, context).await? {
            let channel = store.state().channel();
            let descriptor = policy.admit(channel.edge(), *channel.payment_terms())?;
            return Ok((store, descriptor));
        }
        blocks.next().await?;
    }
}

/// One step of a setup on certified state. With `blocks`, the read waits for
/// the source to apply the state it asks for; without, a source that cannot
/// answer it fails the step.
async fn observe_setup(
    setup: &SetupService,
    chain: &(impl hellas_chain::FinalizedWorkView + hellas_channel::work_close::TxSink),
    blocks: Option<&mut hellas_chain::client::FinalizedBlocks>,
    health: Option<&mut SourceHealth>,
    context: &commonware_runtime::tokio::Context,
) -> Result<Option<hellas_channel::work_store::ChannelStore>> {
    let query = setup
        .query()
        .await?
        .ok_or(PaidClientError::MissingState("setup names no edge"))?;
    let read = || {
        chain.work_channel_snapshot(WorkChannelQuery {
            edge: query.edge,
            funding: query.funding.clone(),
        })
    };
    let snapshot = match blocks {
        Some(blocks) => crate::client_chain::read_applied(blocks, read).await?,
        None => read().await?.ok_or(PaidClientError::MissingState(
            "no certified setup state is available",
        ))?,
    };
    let read = snapshot
        .finalized_setup(&query)
        .ok_or(PaidClientError::MissingState(
            "setup read answers another query",
        ))?;
    let SetupAdvance { progress, mounted } =
        setup.advance_setup(&read, chain, context.current()).await?;
    if mounted.is_none()
        && let Some(health) = health
        && !health.record(
            snapshot.block().height,
            snapshot.certified_at_ms(),
            context.current(),
        )
    {
        return Err(hellas_chain::QueryError::StateUnavailable(
            "the finalized source has not advanced to a recent block".into(),
        )
        .into());
    }
    match progress {
        end @ (SetupProgress::Aborted(_) | SetupProgress::Faulted(_)) => {
            Err(PaidClientError::SetupEnded(end))
        }
        _ => Ok(mounted),
    }
}

pub async fn bind_paid_endpoint(secret_key: SecretKey) -> Result<Endpoint> {
    Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .alpns(vec![
            hellas_rpc::services::work_setup::WorkSetup::ALPN
                .as_bytes()
                .to_vec(),
            hellas_rpc::services::work::Work::ALPN.as_bytes().to_vec(),
        ])
        .bind()
        .await
        .map_err(PaidClientError::from)
}

/// Asks until the provider countersigns or refuses for good; the open's
/// deadline bounds it.
async fn exchange_setup(
    context: &commonware_runtime::tokio::Context,
    dialer: &ProviderDialer,
    setup: &SetupService,
) -> Result<()> {
    let request = setup.outgoing().await?;
    loop {
        let response = send_setup_exchange(dialer.setup().await?, request.clone()).await?;
        match setup.accept_exchange(response).await {
            Err(hellas_channel::work_handshake::SetupExchangeError::Refused {
                refusal, ..
            }) if refusal.is_retryable() => {
                context.sleep(OBSERVATION_SETUP_POLL).await;
            }
            result => return Ok(result?),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

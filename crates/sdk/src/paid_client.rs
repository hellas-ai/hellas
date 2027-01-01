//! Reusable paid-work sessions: provider authentication, admission, verified delivery,
//! recovery, payment, and finalized settlement.
use commonware_runtime::{Clock as _, Supervisor as _};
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
pub(crate) use observers::{DaemonObserver, ObserverTarget, PayerChannels, ProviderChannels};
pub(crate) mod offer;
mod settlement;
pub use content::recover_content;
pub use error::PaidClientError;
pub use funding::{RecoveredFundingChannel, recover_funding_channels};
pub(crate) use offer::request_quote;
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
use hellas_auth::Digest;
use hellas_chain::client::RemoteLightClient;
use hellas_chain::{FinalizedWorkView as _, WorkBlocks, WorkChannelQuery};
use hellas_channel::model::acceptance::ChainNotReady;
use hellas_channel::model::offer::SignedPaidOffer;
use hellas_channel::model::setup::{ProviderChannelPolicy, WorkChannelDescriptor};
use hellas_channel::model::work::{WorkResultOutcome, work_content};
use hellas_channel::work::{
    ChannelObserver, ClientChannel as _, ClientService, DeliverError, JobProposal, PaidEndpoint,
    PaymentError, ProposeError, look_up_acceptance, propose_work, resume_work_proposal,
};
use hellas_channel::work_handshake::SetupExchangeError;
use hellas_channel::work_open::{FinalizedSetup, SetupAdvance, SetupQuery};
use hellas_channel::work_store::{Channel, JobPhase, JobState};
use hellas_channel::work_store::{SetupDriver, SetupOrigin, SetupResources, SetupState};
use hellas_client::grant::link::WorkLink as ProviderDialer;
use hellas_client::work::payment::pay_for_result;
use hellas_kernel::{EdgeId, Funding, Secp256k1Signer, Secp256k1Verifier};
use hellas_rpc::pb::work::ExchangeSetupRequest;
use hellas_rpc::protocol::invocation::PreparedInvocation;
use hellas_rpc::services::work_setup::WorkSetupClientImpl;
use hellas_store::content::{LocalStore, Scope};
use hellas_wire::ServiceMarker;
#[cfg(test)]
use hellas_wire::iroh::IrohTransport;
use hellas_wire::peers::PeerId;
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
/// attempt. Once the funding is signed and saved, a later attempt takes it up
/// through `recover`, under the reservation it was approved with.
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

    /// The openings with exactly this provider enrollment and node.
    pub(crate) async fn openings(&self) -> Result<Vec<SetupState>> {
        openings(&self.config, self.provider).await
    }

    /// Reject impossible deadlines and collateral before connecting or signing.
    pub fn validate(&self) -> Result<()> {
        validate_terms(self.expected_price, self.timeout)
    }

    fn setup_resources(&self, signer: &Secp256k1Signer) -> SetupResources {
        SetupResources {
            signer: signer.clone(),
            content: self.content.clone(),
        }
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

    /// Every session that shares this also shares its connection.
    pub(crate) fn dialer(&self, endpoint: Endpoint) -> Arc<ProviderDialer> {
        Arc::new(ProviderDialer::new(
            self.provider.node,
            self.provider_addrs.clone(),
            endpoint,
            self.trust(),
            self.context.clone(),
        ))
    }
}

pub(crate) async fn openings(
    config: &WorkConfig,
    provider: hellas_client::ProviderAddress,
) -> Result<Vec<SetupState>> {
    let mut openings = Vec::new();
    for opening in config.setups(hellas_kernel::Side::A).all().await? {
        if hellas_client::ProviderAddress::of(&opening.offer().offer().provider)? == provider {
            openings.push(opening);
        }
    }
    Ok(openings)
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

fn check_client_party(
    bundle: &hellas_channel::model::bundle::ChannelSetup,
    owner: hellas_auth::authority::PrincipalId,
    delegate: hellas_kernel::Key,
) -> Result<()> {
    let party = bundle.parties().get(hellas_kernel::Side::A);
    if party.owner().to_bytes() != *owner.as_bytes() {
        return Err(PaidClientError::InputMismatch("client coin owner"));
    }
    if party.signer() != delegate {
        return Err(PaidClientError::InputMismatch("client settlement identity"));
    }
    if party.payout_delegation().key() != Some(delegate) {
        return Err(PaidClientError::InputMismatch("client payout delegation"));
    }
    Ok(())
}

/// What the client put into a channel that opened at `origin`.
fn funded_value(opening: &SetupState, origin: SetupOrigin) -> Result<u64> {
    let bundle = opening.bundle();
    bundle
        .terms()
        .funding_value(
            hellas_kernel::Side::A,
            hellas_kernel::BlockHeight::new(origin.height),
            bundle.funding().iter().count(),
            hellas_chain::domain::KERNEL_FEES,
        )
        .map_err(|_| PaidClientError::InputMismatch("channel funding value"))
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

/// A funded channel. Its owner sends one proposal and one payment at a time;
/// accepted jobs collect concurrently through the shared channel.
pub struct PaidWorkSession {
    provider_assurance: hellas_rpc::Assurance,
    args: PaidWorkOptions,
    descriptor: WorkChannelDescriptor,
    setup_id: SetupId,
    policy: ProviderChannelPolicy,
    dialer: Arc<ProviderDialer>,
    client: ClientService,
    observer: Option<SessionObserver>,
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
            match descriptor.check_ready(&observed) {
                Ok(ready) => match client.observe_ready(ready).await {
                    Ok(()) | Err(hellas_channel::work::EndpointError::ObservationStale) => {}
                    Err(error) => return Err(error.into()),
                },
                Err(_) => client.observe_unavailable(observed.height).await?,
            }
            if matches!(close_at, CloseAt::AdmissionCutoff) {
                driver
                    .close_after_last_job(descriptor.fixed_price(), chain)
                    .await?;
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

fn payer(
    context: &commonware_runtime::tokio::Context,
    store: hellas_channel::work_store::ChannelStore,
    signer: &Secp256k1Signer,
) -> Result<ClientService> {
    let endpoint = PaidEndpoint::recover(store, signer.clone())?;
    Ok(ClientService::new(context.child("paid_channel"), endpoint))
}

async fn run_observer(
    context: commonware_runtime::tokio::Context,
    mut target: ObserverTarget,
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
        if let ObserverTarget::Channel(client) = &target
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
        let step: Result<()> = match (&target, &chain) {
            (ObserverTarget::Setup(setup), Some(source)) => {
                let owner = daemon.as_ref().expect("armed setups have a daemon owner");
                let woke = context.current();
                let read = observe_setup(setup, source, None, Some(&mut health), &context);
                match observer_read(&context, woke, read).await {
                    Ok(Some(store)) => {
                        let client = match payer(&context, store, &owner.signer) {
                            Ok(client) => client,
                            Err(error) => {
                                owner.fail(&error);
                                break;
                            }
                        };
                        target = ObserverTarget::Channel(client.observer());
                        owner
                            .state
                            .send_replace(ChannelState::Funded(client, false));
                        continue;
                    }
                    Ok(None) => Ok(()),
                    Err(PaidClientError::SetupExpired) => {
                        owner.finish(0).await;
                        break;
                    }
                    Err(error) => Err(error),
                }
            }
            (ObserverTarget::Channel(client), Some(source)) => {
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
                if let Ok((settled, closing, floor)) = client
                    .with_state(|state| (state.is_settled(), state.is_closing(), state.cursor().0))
                    .await
                {
                    if settled {
                        if let Some(owner) = &daemon {
                            owner.finish(floor).await;
                        }
                        break;
                    }
                    if let Some(owner) = &daemon {
                        owner.publish(client, closing).await;
                    }
                }
                step
            }
            (_, None) => Ok(()),
        };
        if let Err(error) = &step {
            if let ObserverTarget::Channel(client) = &target {
                let _ = client.suspend().await;
            }
            tracing::debug!(%error, "paid client observation unavailable");
        }
        if chain.is_none() || step.is_err() {
            let cursor = match target.cursor().await {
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
        let client = match &target {
            ObserverTarget::Channel(client) => Some(client),
            ObserverTarget::Setup(_) => None,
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

#[derive(Default)]
pub(crate) struct OpenIntent<'a> {
    pub(crate) job: Option<Box<crate::job::Job>>,
    pub(crate) allow_funding: bool,
    pub(crate) bound: Option<SetupId>,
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

    pub(crate) fn config(&self) -> &WorkConfig {
        &self.args.config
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
    pub async fn open(
        mut args: PaidWorkOptions,
        endpoint: Endpoint,
        settlement_key: Secp256k1Signer,
        owner: Arc<ClientOwner>,
        mode: SessionOpenMode<'_>,
        funding: SessionFundingOptions,
    ) -> Result<Self> {
        let (job, allow_funding) = match mode {
            SessionOpenMode::Any => (None, true),
            SessionOpenMode::Job(job) => (Some(Box::new(job.clone())), true),
            SessionOpenMode::Retained => (None, false),
        };
        if let Some(job) = &job {
            args.require_job(job)?;
        }
        let dialer = args.dialer(endpoint);
        let intent = OpenIntent {
            job,
            allow_funding,
            ..Default::default()
        };
        Self::open_inner(args, dialer, settlement_key, owner, intent, funding, None).await
    }

    /// `args` and `dialer` already carry what the job requires of a provider.
    /// `before_open` runs after selected-policy admission and application
    /// reservation, so a refusal there leaves no signature and no reservation
    /// behind. The earlier of the caller's deadline and the session's
    /// `timeout` (or [`OPEN_TIMEOUT`] without one) is the one deadline of the
    /// whole open: every stage, from source selection to the initial
    /// observation, shares it. Its expiry is what the open was waiting for
    /// when it passed, or [`PaidClientError::Timeout`].
    pub(crate) fn open_inner<'a>(
        args: PaidWorkOptions,
        dialer: Arc<ProviderDialer>,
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
                    dialer,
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
        args: PaidWorkOptions,
        dialer: Arc<ProviderDialer>,
        settlement_key: Secp256k1Signer,
        owner: Arc<ClientOwner>,
        mut intent: OpenIntent<'_>,
        funding: SessionFundingOptions,
        open: &mut Deadline,
    ) -> Result<Self> {
        if let Some(job) = intent.job.as_deref() {
            job.validate_content().await?;
        }

        args.validate()?;
        let context = &*args.context;
        let config = &args.config;
        if !owner.funds(config) {
            return Err(PaidClientError::InvalidOptions(
                "funding owner belongs to another home or chain",
            ));
        }
        if owner.delegate() != settlement_key.party_key() {
            return Err(PaidClientError::InvalidOptions(
                "funding delegate differs from the settlement key",
            ));
        }
        let observed = match (intent.channels, intent.bound) {
            (Some(channels), Some(id)) => Some(
                channels
                    .observed(id)
                    .ok_or(PaidClientError::NoRetainedChannel)?,
            ),
            _ => None,
        };
        let (setup, signed) = if let Some(channel) = observed {
            let signed = channel.signed.clone();
            (SessionSetup::Observed(channel), signed)
        } else {
            let (setup, signed) = intent
                .select_or_fund(&args, &dialer, &settlement_key, &owner, &funding, open)
                .await?;
            (SessionSetup::Selected(setup), signed)
        };
        let policy = signed.offer().policy.clone();
        offer::check_offer(&args, &policy, signed.offer().proposal.terms())?;
        if let Some(job) = intent.job.as_deref() {
            job.check_policy(&policy)?;
        }
        check_client_party(
            &signed.offer().proposal,
            owner.principal(),
            settlement_key.party_key(),
        )?;
        let setup_id = signed.offer().proposal.setup_id();
        // Fresh and retained offers alike must name the addressed enrollment.
        dialer.trust.verify_enrollment(&signed.offer().provider)?;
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
        };
        let selected = match setup {
            SessionSetup::Observed(channel) => {
                let client = channel.attach(context, &dialer).await?;
                return Ok(attached(client, channel));
            }
            SessionSetup::Selected(setup) => setup,
        };
        let SelectedSetup { setup, chain } = *selected;
        let RetainedSetup {
            setup,
            state,
            mounted,
        } = match setup {
            Some(setup) => setup,
            None => {
                let peer = PeerId::from_bytes(*args.provider.node.as_bytes());
                let resources = args.setup_resources(&settlement_key);
                let setups = config.setups(hellas_kernel::Side::A);
                let (setup, state) = setups.create(peer, signed.clone(), resources).await?;
                RetainedSetup {
                    setup,
                    state,
                    mounted: None,
                }
            }
        };
        let descriptor = state.descriptor().clone();
        if let Some(channels) = intent.channels {
            let initial = match mounted {
                Some(store) => {
                    ChannelState::Funded(payer(context, *store, &settlement_key)?, false)
                }
                None => ChannelState::Armed(setup),
            };
            let channel = channels.start(
                context,
                initial,
                descriptor,
                signed,
                config,
                &settlement_key,
                Some(chain.client().clone()),
            );
            let client = channel.attach(context, &dialer).await?;
            return Ok(attached(client, channel));
        }
        let store = match mounted {
            Some(store) => *store,
            None => {
                if let Some(request) = state.request() {
                    exchange_setup(context, &dialer, &setup, request).await?;
                }
                Box::pin(drive_setup(&setup, &chain, context)).await?
            }
        };
        let (client, observer) =
            observe_standalone(store, &descriptor, chain, &args, settlement_key, open).await?;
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
        })
    }

    pub(crate) fn context(&self) -> &Arc<commonware_runtime::tokio::Context> {
        &self.args.context
    }

    /// Identifies this channel's retained setup for settlement recovery.
    pub const fn setup_id(&self) -> SetupId {
        self.setup_id
    }

    /// After draining jobs, join a standalone observer and release its channel.
    /// Daemon sessions borrow the channel from its observer.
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
            tracing::warn!(%error, "paid client channel did not close cleanly");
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
                !state.signatures_frozen()
                    && state
                        .job_by_id(work)
                        .is_some_and(|job| job.phase() == JobPhase::Verified)
            })
            .await?;
        if !payable {
            return Ok(false);
        }
        self.pay_work(work).await?;
        Ok(true)
    }

    /// Signs a proposal for `job` and does not send it.
    pub(crate) async fn sign_job(
        &self,
        job: &crate::job::Job,
        signer: &hellas_auth::ProducerSigningKey,
        purchase: Option<&mut crate::transact::Purchase>,
    ) -> std::result::Result<PaidDelivery, crate::transact::TransactError> {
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
        self.check_prepared(&prepared)?;
        let mut client = self.client.clone();
        let ready = fresh_readiness(&self.args, &client).await?;
        // An unreachable provider leaves nothing signed.
        self.dialer.work().await.map_err(PaidClientError::from)?;
        let proposal = JobProposal {
            prepared_input: prepared,
        };
        client
            .propose(&proposal, &job.content())
            .await
            .map_err(PaidClientError::from)?;
        let work_id = client
            .with_state(|state| state.job_book().pending_proposal())
            .await
            .map_err(PaidClientError::from)?
            .ok_or(PaidClientError::MissingState("signed proposal"))?;
        Ok(PaidDelivery::new(
            self,
            ready,
            work_id,
            proposal.prepared_input,
        ))
    }

    /// Whether the provider accepted `work`. Asks it when its answer is missing.
    pub(crate) async fn has_accepted(&self, work: Digest) -> Result<bool> {
        self.answer_pending().await?;
        self.with_state(|state| {
            state
                .job_by_id(work)
                .is_some_and(|job| job.phase() != JobPhase::HalfSigned)
        })
        .await
    }

    /// Whether sending a refused or unanswered proposal again can still lead to
    /// a job that this buyer can pay for.
    pub(crate) async fn takes_proposal(&self, work: Digest) -> Result<bool> {
        let open = self
            .with_state(|state| {
                let job = state.job_by_id(work)?;
                let until = state.channel().deadlines(job.authorization()).ok()?;
                Some(state.cursor().0 <= until.acceptance.get())
            })
            .await?;
        let unpayable = self
            .managed_channel()
            .is_some_and(|channel| channel.unpayable.load(Ordering::Relaxed));
        Ok(open == Some(true) && !unpayable)
    }

    fn check_prepared(&self, prepared: &PreparedInvocation) -> Result<()> {
        check_request(
            &self.policy,
            prepared,
            self.provider_assurance,
            hellas_auth::PublicKey::Secp256k1(
                self.descriptor
                    .channel()
                    .signer(hellas_kernel::Side::A)
                    .to_bytes(),
            ),
        )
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

    pub(crate) async fn pay_work(&self, work: Digest) -> Result<u64> {
        let channel = self.managed_channel();
        let _turn = match &channel {
            Some(channel) => Some(channel.payments.lock().await),
            None => None,
        };
        let paid = pay_for_result(self.dialer.work().await?, &mut self.client.clone(), work).await;
        if let (Err(PaymentError::Refused { refusal, .. }), Some(channel)) = (&paid, &channel)
            && !refusal.is_retryable()
        {
            channel.unpayable.store(true, Ordering::Relaxed);
        }
        Ok(paid?)
    }

    pub(crate) async fn pay(&self, mut result: PaidWorkResult) -> Result<PaidWorkResult> {
        if result.payable {
            result.credited_cumulative = self.pay_work(result.work_id).await?;
        }
        Ok(result)
    }

    /// Reads local channel state under a short lock.
    pub async fn with_state<R>(
        &self,
        read: impl FnOnce(&hellas_channel::work_store::Channel) -> R,
    ) -> Result<R> {
        Ok(self.client.with_state(read).await?)
    }

    /// Runs a caller-supplied request, resuming a matching active job if present.
    pub async fn run(
        &mut self,
        prepared: PreparedInvocation,
        content: &(LocalStore, Scope),
        progress: Option<hellas_channel::work::PaidProgress>,
    ) -> Result<PaidWorkResult> {
        Box::pin(async {
            self.answer_pending().await?;
            self.run_prepared(prepared, content, &Default::default(), progress, None)
                .await
        })
        .await
    }

    async fn recover_job(&self, work: Digest) -> Result<()> {
        let client = &mut self.client.clone();
        let prepared = {
            let mut endpoint = client.client().await?;
            let state = endpoint.state();
            let job = state.job_by_id(work);
            if let Some((result, _)) = job.and_then(|job| job.result())
                && result.outcome == WorkResultOutcome::Failed
            {
                let evidence = result.transcript_content.id;
                endpoint.rejected(work, evidence).await?;
                return Ok(());
            }
            // A verified delivery needs no body. An unacknowledged certificate
            // is already durable, even after its job has left the open set.
            if job.is_some_and(|job| job.phase() == JobPhase::Verified)
                || endpoint.unacknowledged_payment() == Some(work)
            {
                drop(endpoint);
                self.pay_work(work).await?;
                return Ok(());
            }
            endpoint.load_retained_input(work).await?;
            let job = endpoint
                .state()
                .job_by_id(work)
                .ok_or(PaidClientError::MissingState("recovered job"))?;
            PreparedInvocation::from_canonical_bytes(
                job.prepared_input(),
                hellas_channel::content::MAX_CONTENT_BYTES,
            )?
        };
        match execute_paid_job(
            self,
            prepared,
            &empty_content(),
            &Default::default(),
            None,
            None,
            JobLookup::Retained(work),
        )
        .await
        {
            Ok(_) | Err(PaidClientError::InvocationFailed { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn run_prepared(
        &mut self,
        prepared: PreparedInvocation,
        content: &(LocalStore, Scope),
        hints: &hellas_store::content::SourceHints,
        progress: Option<hellas_channel::work::PaidProgress>,
        accepted: Option<crate::transact::Accepted>,
    ) -> Result<PaidWorkResult> {
        self.check_prepared(&prepared)?;
        execute_paid_job(
            self,
            prepared,
            content,
            hints,
            progress.as_ref(),
            accepted.as_ref(),
            JobLookup::PreparedInput,
        )
        .await
    }
}

fn unfinished(state: &Channel) -> impl Iterator<Item = &JobState> {
    state.jobs_paid_by(state.side()).filter(move |job| {
        // A refused or unanswered proposal is not a job yet.
        if job.phase() == JobPhase::HalfSigned {
            return false;
        }
        job.result()
            .is_some_and(|(result, _)| result.outcome == WorkResultOutcome::Failed)
            || ((!state.is_closing()
                || (job.phase() == JobPhase::Verified && !state.signatures_frozen()))
                && state
                    .channel()
                    .deadlines(job.authorization())
                    .is_ok_and(|d| d.payment.get() >= state.cursor().0)
                && (!job.prepared_input().is_empty()
                    || job.phase() == JobPhase::Verified
                    || state.retained_roots().contains_key(&job.work_id())))
    })
}

/// Whether the same step can work later: the link failed, or the provider
/// cannot answer yet.
pub(crate) fn may_pass(error: &PaidClientError) -> bool {
    use hellas_client::ClientError;
    match error {
        PaidClientError::Client(ClientError::Connect { .. } | ClientError::Wire { .. })
        | PaidClientError::Timeout { .. }
        | PaidClientError::Deliver(DeliverError::Transport(_))
        | PaidClientError::Propose(ProposeError::Transport(_))
        | PaidClientError::Payment(
            PaymentError::Transport(_) | PaymentError::AwaitingConfirmation { .. },
        ) => true,
        PaidClientError::Deliver(DeliverError::Refused { refusal, .. })
        | PaidClientError::Payment(PaymentError::Refused { refusal, .. })
        | PaidClientError::Propose(ProposeError::Refused { refusal, .. }) => refusal.is_retryable(),
        _ => false,
    }
}

enum JobLookup {
    Retained(Digest),
    PreparedInput,
}

async fn execute_paid_job(
    session: &PaidWorkSession,
    prepared: PreparedInvocation,
    content: &(LocalStore, Scope),
    hints: &hellas_store::content::SourceHints,
    progress: Option<&hellas_channel::work::PaidProgress>,
    accepted: Option<&crate::transact::Accepted>,
    lookup: JobLookup,
) -> Result<PaidWorkResult> {
    let delivery = propose_paid_job(session, prepared, content, lookup, hints).await?;
    session
        .pay(delivery.collect(progress, accepted, None).await?)
        .await
}

async fn propose_paid_job(
    session: &PaidWorkSession,
    prepared: PreparedInvocation,
    content: &(LocalStore, Scope),
    lookup: JobLookup,
    hints: &hellas_store::content::SourceHints,
) -> Result<PaidDelivery> {
    let client = &mut session.client.clone();
    let dialer = &session.dialer;
    let ready = fresh_readiness(&session.args, client).await?;
    let existing = match lookup {
        JobLookup::Retained(work) => Some((
            work,
            client
                .with_state(|state| state.job_by_id(work).map(JobState::phase))
                .await?
                .ok_or(PaidClientError::MissingState("recovered job"))?,
        )),
        JobLookup::PreparedInput => {
            let input = work_content(hellas_rpc::ContentRef::for_bytes(
                &prepared.canonical_bytes()?,
            ));
            let existing = client
                .with_state(|state| {
                    let current = state.cursor().0;
                    let mut matches = state.jobs_paid_by(state.side()).filter(|job| {
                        job.authorization().input_content == input
                            && state
                                .channel()
                                .deadlines(job.authorization())
                                .is_ok_and(|d| {
                                    d.payment.get() >= current
                                        && (job.phase() != JobPhase::HalfSigned
                                            || d.acceptance.get() >= current)
                                })
                    });
                    let first = matches.next().map(|job| (job.work_id(), job.phase()));
                    if matches.next().is_some() {
                        return Err(PaidClientError::AmbiguousRecovery);
                    }
                    Ok(first)
                })
                .await??;
            if let Some((work, _)) = existing {
                client.restore_input(work, &ready, &prepared).await?;
            }
            existing
        }
    };
    let proposal = JobProposal {
        prepared_input: prepared,
    };
    let (work_id, collected) = match existing {
        Some((work_id, JobPhase::HalfSigned)) => (
            resume_work_proposal(dialer.work().await?, client, work_id, content, hints).await?,
            None,
        ),
        Some((work_id, JobPhase::Ready | JobPhase::Verified)) => {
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
        Some((work_id, _)) => (work_id, None),
        None => (
            propose_work(dialer.work().await?, client, &proposal, content, hints).await?,
            None,
        ),
    };
    let mut delivery = PaidDelivery::new(session, ready, work_id, proposal.prepared_input);
    delivery.collected = collected;
    Ok(delivery)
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
    pub(crate) work_id: hellas_auth::Digest,
    collected: Option<Vec<u8>>,
}
impl PaidDelivery {
    fn new(
        session: &PaidWorkSession,
        ready: hellas_channel::model::setup::ReadyChannel,
        work_id: Digest,
        prepared: PreparedInvocation,
    ) -> Self {
        Self {
            setup_id: session.setup_id,
            client: session.client.clone(),
            dialer: session.dialer.clone(),
            chain_config: session.args.config.clone(),
            context: session.args.context.clone(),
            ready,
            prepared,
            work_id,
            collected: None,
        }
    }

    /// Sends the signed proposal and keeps the provider's answer.
    pub(crate) async fn propose(&mut self, job: &crate::job::Job) -> Result<()> {
        resume_work_proposal(
            self.dialer.work().await?,
            &mut self.client,
            self.work_id,
            &job.content(),
            job.source_hints(),
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn collect(
        self,
        progress: Option<&hellas_channel::work::PaidProgress>,
        accepted: Option<&crate::transact::Accepted>,
        observe: Option<&crate::execution::VerifiedExecution>,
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
            collected,
        } = self;
        let client = &mut client;
        let ready = &ready;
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
        // The channel checked the signed result against this transcript, so
        // its outcome is the classifier's payment decision.
        let (acceptance_signature, payable, job_price) = client
            .with_state(|state| {
                let job = state.job_by_id(work_id)?;
                let (result, _) = job.result()?;
                Some((
                    job.provider_signature()?,
                    result.outcome == WorkResultOutcome::Finished,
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

struct RetainedSetup {
    setup: SetupDriver,
    state: SetupState,
    mounted: Option<Box<hellas_channel::work_store::ChannelStore>>,
}

struct SelectedSetup {
    /// `None` for a new offer, recorded once the session accepts it.
    setup: Option<RetainedSetup>,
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
        dialer: &'a ProviderDialer,
        settlement_key: &'a Secp256k1Signer,
        owner: &'a Arc<ClientOwner>,
        funding: &'a SessionFundingOptions,
        open: &'a mut Deadline,
    ) -> futures::future::BoxFuture<'a, Result<(Box<SelectedSetup>, SignedPaidOffer)>> {
        Box::pin(async move {
            let config = &args.config;
            let context = &*args.context;
            // A fast validator can be behind the last block a retained channel
            // was read at, and the channel refuses a read below that block.
            // Establish that floor before a source is chosen.
            let setups = offer::RetainedSetups::discover(args).await?;
            let ended = self.channels.map_or(0, |channels| channels.floor());
            let floor = setups.floor.unwrap_or(0).max(ended);
            let retained = match setups.floor {
                Some(_) => {
                    let remote =
                        crate::client_chain::connect_at(config, context, open.at, floor).await?;
                    open.chain = Some(remote.clone());
                    let chain = WorkBlocks::new(remote.clone()).with_min_height(floor);
                    let chosen =
                        Box::pin(setups.select(args, settlement_key, &chain, self)).await?;
                    chosen.map(|setup| {
                        let signed = setup.state.offer().clone();
                        (remote, Some(setup), signed)
                    })
                }
                None => None,
            };
            let (remote, setup, signed) = match retained {
                Some(retained) => retained,
                None if !self.allow_funding => {
                    return Err(PaidClientError::NoRetainedChannel);
                }
                None => {
                    // Funding decisions rest on a recent certified tip at or
                    // above the retained floor; the quote's own height is waited
                    // for at each tip below.
                    let (remote, _) =
                        crate::client_chain::connect_recent(config, context, open.at, floor)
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
                                dialer,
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
                        dialer,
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
                    (remote, None, signed)
                }
            };
            let chain = WorkBlocks::new(remote).with_min_height(floor);
            Ok((Box::new(SelectedSetup { setup, chain }), signed))
        })
    }
}

fn observe_standalone<'a>(
    mounted: hellas_channel::work_store::ChannelStore,
    descriptor: &'a WorkChannelDescriptor,
    chain: WorkBlocks<RemoteLightClient>,
    args: &'a PaidWorkOptions,
    settlement_key: Secp256k1Signer,
    open: &'a mut Deadline,
) -> futures::future::BoxFuture<'a, Result<(ClientService, tokio::task::JoinHandle<()>)>> {
    Box::pin(async move {
        let config = &args.config;
        let context = &*args.context;
        let deadline = open.at;
        let mut remote = chain.client().clone();
        let chain = chain.with_min_height(mounted.state().cursor().0);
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
        let client = payer(context, mounted, &settlement_key)?;
        if snapshot.edge().is_some() {
            client
                .observer()
                .drive()?
                .advance_close(&snapshot.observed_channel(), &chain)
                .await?;
        } else {
            // The observer recovers the Close from the blocks this side missed.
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
            // release the channel before a caller can immediately reopen it.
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
                    let observed = observe_client(&observer, descriptor, &chain, &mut health, (&mut history, &mut history_source), Some(config), context, CloseAt::Horizon).await;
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
            ObserverTarget::Channel(client.observer()),
            descriptor.clone(),
            config.clone(),
            Some(remote),
            None,
        ));
        Ok((client, observer))
    })
}

async fn drive_setup(
    setup: &SetupDriver,
    chain: &WorkBlocks<RemoteLightClient>,
    context: &commonware_runtime::tokio::Context,
) -> Result<hellas_channel::work_store::ChannelStore> {
    let mut blocks = chain.client().finalized_blocks().await?;
    loop {
        if let Some(store) = observe_setup(setup, chain, Some(&mut blocks), None, context).await? {
            return Ok(store);
        }
        blocks.next().await?;
    }
}

/// A certified read of an opening's channel. With `blocks`, it waits for the
/// source to apply the state it asks for; without, a source that cannot
/// answer fails it.
async fn read_setup(
    chain: &impl hellas_chain::FinalizedWorkView,
    blocks: Option<&mut hellas_chain::client::FinalizedBlocks>,
    query: &SetupQuery,
) -> Result<FinalizedSetup> {
    let read = || chain.work_channel_snapshot(query.into());
    let snapshot = match blocks {
        Some(blocks) => crate::client_chain::read_applied(blocks, read).await?,
        None => read().await?.ok_or(PaidClientError::MissingState(
            "no certified setup state is available",
        ))?,
    };
    snapshot
        .finalized_setup(query)
        .ok_or(PaidClientError::MissingState(
            "setup read answers another query",
        ))
}

/// One step of a setup on certified state.
async fn observe_setup(
    setup: &SetupDriver,
    chain: &(impl hellas_chain::FinalizedWorkView + hellas_channel::work_close::TxSink),
    blocks: Option<&mut hellas_chain::client::FinalizedBlocks>,
    health: Option<&mut SourceHealth>,
    context: &commonware_runtime::tokio::Context,
) -> Result<Option<hellas_channel::work_store::ChannelStore>> {
    let read = read_setup(chain, blocks, setup.query()).await?;
    let advance = setup.advance(&read, chain, context.current()).await?;
    if let SetupAdvance::Mounted(channel) = advance {
        return Ok(Some(*channel));
    }
    if let Some(health) = health
        && !health.record(read.height, read.certified_at_ms, context.current())
    {
        return Err(hellas_chain::QueryError::StateUnavailable(
            "the finalized source has not advanced to a recent block".into(),
        )
        .into());
    }
    match advance {
        SetupAdvance::Expired => Err(PaidClientError::SetupExpired),
        _ => Ok(None),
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
    setup: &SetupDriver,
    request: ExchangeSetupRequest,
) -> Result<()> {
    loop {
        let response = WorkSetupClientImpl::new(dialer.setup().await?)
            .exchange_setup(request.clone())
            .await
            .map_err(SetupExchangeError::from)?;
        match setup.accept_exchange(response).await {
            Err(SetupExchangeError::Refused { refusal, .. }) if refusal.is_retryable() => {
                context.sleep(OBSERVATION_SETUP_POLL).await;
            }
            result => {
                result?;
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

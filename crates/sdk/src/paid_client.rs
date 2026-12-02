//! Reusable paid-work sessions: provider authentication, admission, verified delivery,
//! journal recovery, payment, and finalized settlement. Journals are client-owned.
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
pub use settlement::{
    FinalizedChannelSettlement, RetainedSettlementChannel, channel_is_settled,
    finalized_channel_settlement, retained_settlement_channels, settle_channel,
};
pub(crate) use settlement::{recover_close, settle_attempt};
type Result<T, E = PaidClientError> = std::result::Result<T, E>;
use crate::client_owner::ClientOwner;
use crate::work_link::WorkLink as ProviderDialer;
use hellas_chain::LightClient as _;
use hellas_chain::client::RemoteLightClient;
use hellas_chain::{FinalizedWorkView as _, WorkBlocks, WorkChannelQuery};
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

/// Chain reads keep their recovery bound even when the caller sets none.
pub(crate) fn read_timeout(timeout: Option<Duration>) -> Duration {
    timeout.map_or(OBSERVATION_MAX_AGE, |timeout| {
        timeout.min(OBSERVATION_MAX_AGE)
    })
}

/// How long owner funding may wait for its transaction to finalize. That
/// spans blocks, not one read, so the caller's deadline bounds it; without
/// one it keeps the read bound.
pub(crate) fn funding_timeout(timeout: Option<Duration>) -> Duration {
    timeout.unwrap_or(OBSERVATION_MAX_AGE)
}

/// The channel's readiness from a confirmation that has not lapsed, within
/// the caller's deadline. See [`ChannelObserver::fresh_readiness`].
async fn fresh_readiness(
    client: &ClientService,
    timeout: Option<Duration>,
) -> Result<hellas_channel::model::setup::ReadyChannel> {
    within(timeout, "channel readiness", async {
        Ok(client.observer().fresh_readiness().await?)
    })
    .await
}

/// Bounds `work` by the caller's timeout; without one it waits until done.
async fn within<T>(
    timeout: Option<Duration>,
    stage: &'static str,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, work)
            .await
            .map_err(|_| PaidClientError::Timeout { stage })?,
        None => work.await,
    }
}

impl PaidWorkOptions {
    pub fn journal_root(&self) -> StoreLocation {
        self.config
            .chain
            .client_journals(&self.provider.to_string())
    }

    /// Reject impossible deadlines and collateral before connecting or signing.
    pub fn validate(&self) -> Result<()> {
        validate_terms(self.expected_price, self.timeout)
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
    blocks: Option<&mut hellas_chain::client::FinalizedBlocks>,
    poll: Duration,
    defence: impl Future<Output = ()>,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "inventory class B/C: the certified-read poll the response window is sized for"
    )]
    let wait = tokio::time::sleep(poll);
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
    close_at: CloseAt,
) -> Result<()> {
    observer_read(async {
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
        if !health.record(snapshot.block().height, snapshot.certified_at_ms()) {
            return Err(hellas_chain::QueryError::StateUnavailable(
                "the finalized source has not advanced to a recent block".into(),
            )
            .into());
        }
        Ok::<_, PaidClientError>(())
    })
    .await
}

async fn observer_read<T>(read: impl Future<Output = Result<T>>) -> Result<T> {
    let span = hellas_rpc::request_span!(target: "hellas_request", parent: None, "paid.channel.observe", hellas.channel.role = "client");
    tokio::time::timeout(OBSERVATION_MAX_AGE, read.instrument(span))
        .await
        .unwrap_or(Err(PaidClientError::Timeout {
            stage: "channel observer",
        }))
}

fn spawn_observer(
    journal: ObserverJournal,
    descriptor: WorkChannelDescriptor,
    config: WorkConfig,
    remote: Option<RemoteLightClient>,
    daemon: Option<DaemonObserver>,
) -> tokio::task::JoinHandle<()> {
    let blocks = remote.as_ref().map(RemoteLightClient::watch_finalized);
    let validators = config.clone();
    let mut sources = config;
    tokio::spawn(run_observer(
        journal,
        descriptor,
        remote.map(WorkBlocks::new),
        blocks,
        Some(validators),
        daemon,
        move |floor| {
            sources.chain.rotate_validators();
            let config = sources.clone();
            async move {
                let remote =
                    crate::client_chain::connect_at(&config, OBSERVATION_MAX_AGE, floor).await?;
                let blocks = remote.watch_finalized();
                Ok((WorkBlocks::new(remote).with_min_height(floor), Some(blocks)))
            }
        },
    ))
}

/// Runs the payer observer over certified channel sources selected by minimum height.
pub(crate) async fn run_observer<S, D, F>(
    mut journal: ObserverJournal,
    descriptor: WorkChannelDescriptor,
    mut chain: Option<S>,
    mut blocks: Option<hellas_chain::client::FinalizedBlocks>,
    validators: Option<WorkConfig>,
    daemon: Option<DaemonObserver>,
    mut dial: D,
) where
    S: hellas_chain::FinalizedWorkView
        + hellas_chain::work_view::ChannelHistory
        + hellas_channel::work_close::TxSink
        + Sync,
    D: FnMut(u64) -> F,
    F: Future<
        Output = Result<
            (S, Option<hellas_chain::client::FinalizedBlocks>),
            hellas_chain::QueryError,
        >,
    >,
{
    let close_at = if daemon.is_some() {
        CloseAt::AdmissionCutoff
    } else {
        CloseAt::Horizon
    };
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
                owner.finish(floor);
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
                match observer_read(observe_setup(setup, source, Some(&mut health))).await {
                    Ok(Some(store)) => {
                        let admission = PaidChannelAdmission::of(store.state());
                        let client = match PaidEndpoint::recover(store, owner.signer.clone()) {
                            Ok(endpoint) => ClientService::new(endpoint),
                            Err(error) => {
                                tracing::error!(%error, "cannot recover funded channel");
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
                        if let Ok(floor) = journal.cursor().await {
                            owner.finish(floor);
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
                    validators.as_ref(),
                    close_at,
                )
                .await;
                if let Ok((admission, floor)) = client
                    .with_state(|s| (PaidChannelAdmission::of(s), s.cursor().0))
                    .await
                {
                    if admission == PaidChannelAdmission::Settled {
                        if let Some(owner) = &daemon {
                            owner.finish(floor);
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
            let Ok(cursor) = journal.cursor().await else {
                break;
            };
            match dial(health.reconnect_floor(cursor)).await {
                Ok((next, wake)) => {
                    let first = chain.is_none();
                    blocks = wake;
                    chain = Some(next);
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
        next_wake(blocks.as_mut(), poll, async {
            match client {
                Some(client) => client.defense_requested().await,
                None => std::future::pending().await,
            }
        })
        .await;
    }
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
            None,
            funding,
        )
    }

    /// `before_open` runs after selected-policy admission and application
    /// reservation, so a refusal there leaves no signature and no reservation
    /// behind. `connection_timeout` bounds reaching the provider only.
    pub(crate) fn open_inner<'a>(
        args: PaidWorkOptions,
        endpoint: Endpoint,
        settlement_key: Secp256k1Signer,
        owner: Arc<ClientOwner>,
        intent: OpenIntent<'a>,
        connection_timeout: Option<Duration>,
        funding: SessionFundingOptions,
    ) -> futures::future::BoxFuture<'a, Result<Self>> {
        Box::pin(Self::open_session(
            args,
            endpoint,
            settlement_key,
            owner,
            intent,
            connection_timeout,
            funding,
        ))
    }

    async fn open_session(
        args: PaidWorkOptions,
        endpoint: Endpoint,
        settlement_key: Secp256k1Signer,
        owner: Arc<ClientOwner>,
        mut intent: OpenIntent<'_>,
        connection_timeout: Option<Duration>,
        funding: SessionFundingOptions,
    ) -> Result<Self> {
        if let Some(job) = intent.job.as_deref() {
            job.validate_content().await?;
        }

        args.validate()?;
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
                .select_or_fund(
                    &args,
                    &endpoint,
                    &settlement_key,
                    &owner,
                    connection_timeout,
                    &funding,
                )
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
                let client = channel.attach(&dialer, args.timeout).await?;
                return Ok(attached(client, channel));
            }
            SessionSetup::Selected(setup) => setup,
        };
        let SelectedSetup {
            mut store,
            remote,
            chain,
            reconnect,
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
        // A retained gateway route must be reachable before it occupies the
        // request. Direct journal recovery/settlement can remain offline.
        if reconnect && let Some(timeout) = connection_timeout {
            within(Some(timeout), "paid provider connection", async {
                dialer.setup().await?;
                Ok(())
            })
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
                ChannelState::Armed(SetupService::new(setup)),
                descriptor,
                signed,
                config,
                &settlement_key,
                Some(remote),
            );
            drop(_opening);
            let client = channel.attach(&dialer, args.timeout).await?;
            return Ok(attached(client, channel));
        }
        let setup_service = SetupService::new(setup);
        if revision == Some(2) {
            exchange_setup(&dialer, &setup_service, args.timeout).await?;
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

    /// Sign and submit a cooperative close after both journals have drained their payer jobs.
    pub async fn agree_close(&mut self) -> Result<hellas_rpc::SubmitTxOutcome> {
        use hellas_channel::work_close::{AgreedConsent, TxSink};
        let timeout = read_timeout(self.args.timeout);
        let channel = self.descriptor.channel().clone();
        let floor = self.client.with_state(|s| s.cursor().0).await?;
        let remote = crate::client_chain::connect_at(&self.args.config, timeout, floor).await?;
        let chain = WorkBlocks::new(remote).with_min_height(floor);
        let read = settlement::channel_read(&chain, &channel).await?;
        let local = {
            let mut endpoint = self.client.client().await?;
            endpoint.observe(&read.observed_channel()).await?;
            endpoint.agree_close(None).await?
        };
        let request = hellas_rpc::pb::work::AgreeCloseRequest {
            route: Some(hellas_rpc::pb::work::WorkRoute::payment(channel.id())),
            consent: local.encode(),
        };
        let transport = self.dialer.work().await?;
        let response = hellas_rpc::call::unary::<_, hellas_rpc::services::work::AgreeClose>(
            &transport,
            request,
            hellas_wire::Metadata::new(),
        )
        .await
        .map_err(|s| hellas_client::ClientError::wire("cooperative close", s))?;
        let other = AgreedConsent::decode(&response.consent)
            .ok_or(PaidClientError::InputMismatch("peer close consent"))?;
        let read = settlement::channel_read(&chain, &channel).await?;
        let signatures = if local.side == hellas_kernel::Side::A {
            [local, other]
        } else {
            [other, local]
        };
        let tx = hellas_channel::work_close::agreed_close(
            &channel,
            &read.observed_channel(),
            signatures,
        )?;
        chain
            .submit(tx)
            .await
            .map_err(hellas_channel::work_close::CatchUpError::from)
            .map_err(Into::into)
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
        let ready = fresh_readiness(&self.client, self.args.timeout).await?;
        self.needs_recovery = true;
        Ok(propose_paid_job(
            self.setup_id,
            prepared,
            &job.content(),
            &self.dialer,
            &self.args.config,
            &mut self.client,
            &ready,
            JobLookup::New,
            Some(proposed),
            job.source_hints(),
        )
        .await?)
    }

    pub(crate) fn assurance(&self) -> hellas_rpc::Assurance {
        self.provider_assurance
    }

    pub(crate) async fn pay(&mut self, mut result: PaidWorkResult) -> Result<PaidWorkResult> {
        result.credited_cumulative = pay_on(&self.dialer, &mut self.client, result.work_id).await?;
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
        let ready = fresh_readiness(client, args.timeout).await?;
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
                                tracing::info!(
                                    work_id = %hex::encode(job.work_id().as_bytes()),
                                    payment_deadline = ?deadline,
                                    "retaining expired unpaid job without retrying execution",
                                );
                            }
                            failed || payable
                        })
                        .map(|job| job.work_id())
                        .collect::<Vec<_>>()
                })
                .await?;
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
                    match client.client().await?.retained_content(work_id)? {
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
                    &args.config,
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
                let ready = fresh_readiness(client, args.timeout).await?;
                execute_paid_job(
                    *setup_id,
                    prepared,
                    content,
                    hints,
                    dialer,
                    &args.config,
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
    chain_config: &WorkConfig,
    client: &mut ClientService,
    ready: &hellas_channel::model::setup::ReadyChannel,
    progress: Option<&hellas_channel::work::PaidProgress>,
    accepted: Option<&crate::transact::Accepted>,
    lookup: JobLookup,
    proposed: Option<&Arc<AtomicBool>>,
    purchase: Option<&mut crate::transact::Purchase>,
) -> Result<PaidWorkResult> {
    let delivery = propose_paid_job(
        setup_id,
        prepared,
        content,
        dialer,
        chain_config,
        client,
        ready,
        lookup,
        proposed,
        hints,
    )
    .await?;
    let mut purchase = purchase;
    let mut result = delivery
        .collect(progress, accepted, purchase.as_deref_mut())
        .await?;
    result.credited_cumulative = pay_on(dialer, client, result.work_id).await?;
    if let Some(purchase) = purchase {
        purchase.paid(result.work_id)?;
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
async fn propose_paid_job(
    setup_id: SetupId,
    prepared: PreparedInvocation,
    content: &(LocalStore, Scope),
    dialer: &Arc<ProviderDialer>,
    chain_config: &WorkConfig,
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
        chain_config: chain_config.clone(),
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
        mut purchase: Option<&mut crate::transact::Purchase>,
    ) -> Result<PaidWorkResult> {
        let Self {
            setup_id,
            mut client,
            dialer,
            chain_config,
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
                && let Err(error) =
                    file_retained_violation(client, &chain_config, ready.channel(), work_id).await
            {
                tracing::warn!(%work_id, %error, "paid violation evidence remains available for filing");
            }
            let delivery = delivery?;
            check_payment_window(client, work_id).await?;
            delivery.transcript.to_vec()
        };
        let verified = verify_transcript(
            &prepared,
            ready.invocation_policy(),
            &hellas_auth::PublicKey::Secp256k1(
                ready.channel().signer(hellas_kernel::Side::A).to_bytes(),
            ),
            &hellas_auth::PublicKey::Secp256k1(
                ready.channel().signer(hellas_kernel::Side::B).to_bytes(),
            ),
            &transcript,
        )?;
        let output = verified.output;
        if let hellas_rpc::protocol::invocation::output::Outcome::Failed(reason) = output.outcome {
            client
                .client()
                .await?
                .rejected(work_id, verified.transcript.id().digest())
                .await?;
            if let Some(purchase) = purchase {
                purchase.unpaid(work_id)?;
            }
            return Err(PaidClientError::InvocationFailed { work_id, reason });
        }
        client.client().await?.verified(work_id, &prepared).await?;
        let job_price = client
            .with_state(|state| {
                state
                    .job_by_id(work_id)
                    .map(|job| job.authorization().price)
            })
            .await?
            .ok_or(PaidClientError::MissingState("accepted job price"))?;
        Ok(PaidWorkResult {
            setup_id,
            edge: ready.channel().edge(),
            channel_id: ready.channel().id(),
            work_id,
            acceptance_signature,
            job_price,
            credited_cumulative: 0,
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
    let bound = OBSERVATION_MAX_AGE;
    tokio::time::timeout(bound, async {
        let remote = crate::client_chain::connect_at(config, bound, floor).await?;
        let chain = WorkBlocks::new(remote).with_min_height(floor);
        let snapshot = settlement::channel_read(&chain, channel).await?;
        submit_retained_violation(client, &snapshot.observed_channel(), &chain).await
    })
    .await
    .unwrap_or(Err(PaidClientError::Timeout {
        stage: "violation filing",
    }))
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
    caller: &hellas_auth::PublicKey,
    provider: &hellas_auth::PublicKey,
    transcript: &[u8],
) -> Result<hellas_rpc::protocol::invocation::VerifiedOutput> {
    let facts = policy.admit(prepared, caller)?;
    let events =
        hellas_channel::model::work::decode_transcript(transcript, facts.max_spool_bytes as usize)?;
    Ok(prepared.verify_output(policy, caller, provider, &events)?)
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
    reconnect: bool,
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
        connection_timeout: Option<Duration>,
        funding: &'a SessionFundingOptions,
    ) -> futures::future::BoxFuture<'a, Result<(Box<SelectedSetup>, SignedPaidOffer)>> {
        Box::pin(async move {
            let config = &args.config;
            let read_timeout = read_timeout(args.timeout);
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
            let setups =
                offer::RetainedSetups::discover(&journal_root, config.network(), args.provider)
                    .await?;
            let floor = setups
                .floor()
                .map(|height| height.max(self.channels.map_or(0, |channels| channels.floor())));
            // Source selection for new funding is the first stage of that funding.
            let funding_deadline =
                crate::client_chain::Deadline::after(funding_timeout(args.timeout));
            let remote = match floor {
                None if self.allow_funding => funding::connect(config, funding_deadline).await?,
                _ => {
                    crate::client_chain::connect_at(config, read_timeout, floor.unwrap_or(0))
                        .await?
                }
            };
            let chain = WorkBlocks::new(remote.clone()).with_min_height(floor.unwrap_or(0));
            let retained = setups.select(&chain).await?;
            let reconnect = retained.is_some();
            let (store, signed) = match retained {
                Some(retained) => retained,
                None if !self.allow_funding => {
                    return Err(PaidClientError::NoRetainedChannel);
                }
                None => {
                    // Funding is decided at this tip. A quote the caller kept
                    // is used only if it can still fund a channel here; one of
                    // a setup that has since ended, or one past its horizon,
                    // gives way to a fresh quote.
                    let tip = crate::client_chain::certified_tip(&remote)
                        .await
                        .ok_or(PaidClientError::MissingState("certified funding height"))?;
                    let fundable = |quote: PaidQuote| {
                        quote.fundable_at(args, settlement_key, owner.principal(), &tip)
                    };
                    let quote = match self.quote.take().and_then(|quote| fundable(quote).ok()) {
                        Some(quote) => quote,
                        None => fundable(
                            within(
                                connection_timeout,
                                "paid provider connection",
                                request_paid_quote(
                                    args,
                                    endpoint,
                                    settlement_key,
                                    owner.principal(),
                                ),
                            )
                            .await?,
                        )?,
                    };
                    if let Some(job) = self.job.as_deref() {
                        job.check_policy(&quote.quote.policy)?;
                    }
                    if let Some(observe) = &funding.on_quote {
                        observe(&quote.quote);
                    }
                    let signed = offer::fund_offer(
                        args,
                        endpoint,
                        settlement_key,
                        owner,
                        &remote,
                        quote,
                        crate::client_owner::FundingControls {
                            deadline: funding_deadline,
                            approval: funding.approval.as_deref(),
                            before_sign: self.before_open.take(),
                        },
                    )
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
                    (store, signed)
                }
            };
            Ok((
                Box::new(SelectedSetup {
                    store,
                    remote,
                    chain,
                    reconnect,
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
        let read_timeout = read_timeout(args.timeout);
        let result = drive_setup(setup_service, policy, &chain).await;
        setup_service.close().await;
        let (mounted, descriptor) = result?;
        // A completed setup journal stops at the height that finished the
        // handshake, while the channel journal it mounted keeps advancing.
        // The source chosen for the setup floor can therefore be behind the
        // channel's own cursor by the time the channel is mounted. Reselect
        // at that cursor before the readiness read: a source below it is
        // refused by the journal's own height guard, and waiting for the
        // same fast source to catch up would never mount.
        // One unretried read: a source that cannot report its tip, or whose tip
        // regressed below state it already proved, is reselected like one that is
        // merely behind, rather than retried until the open deadline.
        let channel_floor = mounted.state().cursor().0;
        let tip = remote.get_latest_block().await;
        let (mut remote, chain) = if !matches!(&tip, Ok(Some(block)) if block.height >= channel_floor)
        {
            let remote =
                crate::client_chain::connect_at(config, read_timeout, channel_floor).await?;
            let chain = WorkBlocks::new(remote.clone()).with_min_height(channel_floor);
            (remote, chain)
        } else {
            (remote, chain.with_min_height(channel_floor))
        };
        let snapshot = settlement::channel_read(&chain, descriptor.channel()).await?;
        let ready = descriptor.check_ready(&snapshot.observed_channel()).ok();
        let initially_ready = ready.is_some();
        let client = ClientService::new(PaidEndpoint::recover(mounted, settlement_key)?);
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
            within(args.timeout, "initial channel observation", async {
                // Readiness changes only with a read of a newer block, so a
                // read that leaves the channel unready waits for one.
                let mut blocks = remote.watch_finalized();
                let mut health = SourceHealth::default();
                let mut history = None;
                let mut history_source = None;
                while client.readiness().await.is_err()
                    && !client.with_state(|state| state.is_closing()).await?
                {
                    let cursor = client.with_state(|state| state.cursor().0).await?;
                    let chain = WorkBlocks::new(remote.clone()).with_min_height(cursor);
                    let observer = client.observer();
                    let observed = observe_client(&observer, &descriptor, &chain, &mut health, (&mut history, &mut history_source), Some(config), CloseAt::Horizon).await;
                    if observed.is_ok() && client.readiness().await.is_err() {
                        next_wake(Some(&mut blocks), OBSERVATION_POLL, observer.defense_requested()).await;
                    }
                    if let Err(error) = observed {
                        observer.suspend().await?;
                        tracing::debug!(%error, "paid client observation unavailable");
                        source_config.chain.rotate_validators();
                        match crate::client_chain::connect_at(
                            &source_config, OBSERVATION_MAX_AGE, health.reconnect_floor(cursor),
                        ).await {
                            Ok(next) => {
                                blocks = next.watch_finalized();
                                remote = next;
                            }
                            Err(error) => tracing::debug!(%error, "waiting for a verified remote chain source"),
                        }
                    }
                }
                Ok(())
            }).await?;
        }
        let observer = spawn_observer(
            ObserverJournal::Channel(client.observer()),
            descriptor.clone(),
            config.clone(),
            Some(remote),
            None,
        );
        Ok((client, descriptor, observer))
    })
}

async fn drive_setup(
    setup: &SetupService,
    policy: &ProviderChannelPolicy,
    chain: &WorkBlocks<RemoteLightClient>,
) -> Result<(
    hellas_channel::work_store::ChannelStore,
    WorkChannelDescriptor,
)> {
    let mut blocks = chain.client().finalized_blocks().await?;
    loop {
        if let Some(store) = observe_setup(setup, chain, None).await? {
            let channel = store.state().channel();
            let descriptor = policy.admit(channel.edge(), *channel.payment_terms())?;
            return Ok((store, descriptor));
        }
        blocks.next().await?;
    }
}

async fn observe_setup(
    setup: &SetupService,
    chain: &(impl hellas_chain::FinalizedWorkView + hellas_channel::work_close::TxSink),
    health: Option<&mut SourceHealth>,
) -> Result<Option<hellas_channel::work_store::ChannelStore>> {
    let query = setup
        .query()
        .await?
        .ok_or(PaidClientError::MissingState("setup names no edge"))?;
    let snapshot = chain
        .work_channel_snapshot(WorkChannelQuery {
            edge: query.edge,
            funding: query.funding.clone(),
        })
        .await?
        .ok_or(PaidClientError::MissingState(
            "no certified setup state is available",
        ))?;
    let read = snapshot
        .finalized_setup(&query)
        .ok_or(PaidClientError::MissingState(
            "setup read answers another query",
        ))?;
    let SetupAdvance { progress, mounted } = setup.advance_setup(&read, chain).await?;
    if mounted.is_none()
        && let Some(health) = health
        && !health.record(snapshot.block().height, snapshot.certified_at_ms())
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

async fn exchange_setup(
    dialer: &ProviderDialer,
    setup: &SetupService,
    timeout: Option<Duration>,
) -> Result<()> {
    let request = setup.outgoing().await?;
    within(timeout, "setup exchange", async {
        loop {
            let response = send_setup_exchange(dialer.setup().await?, request.clone()).await?;
            match setup.accept_exchange(response).await {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "inventory class C: retryable setup refusal"
                )]
                Err(hellas_channel::work_handshake::SetupExchangeError::Refused {
                    refusal,
                    ..
                }) if refusal.is_retryable() => {
                    tokio::time::sleep(OBSERVATION_SETUP_POLL).await;
                }
                result => return Ok(result?),
            }
        }
    })
    .await
}

#[cfg(test)]
pub(crate) mod tests;

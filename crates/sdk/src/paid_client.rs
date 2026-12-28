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
#[cfg(not(test))]
use observers::ChannelState;
#[cfg(test)]
pub(crate) use observers::ChannelState;
pub(crate) use observers::{
    DaemonObserver, ObservedChannel, ObserverJournal, PayerChannels, ProviderChannels,
};
pub(crate) mod offer;
mod settlement;
pub use content::recover_content;
pub(crate) use content::{RecoveredBook, recover_books};
pub use error::PaidClientError;
pub(crate) use funding::client_funding;
pub use funding::{RecoveredFundingChannel, recover_funding_channels, recover_funding_intent};
pub use offer::{PaidQuote, request_paid_quote};
pub(crate) use settlement::recover_close;
pub use settlement::{
    FinalizedChannelSettlement, RetainedSettlementChannel, channel_is_settled,
    finalized_channel_settlement, retained_settlement_channels, retained_wallet_channels,
    settle_channel,
};
type Result<T, E = PaidClientError> = std::result::Result<T, E>;
use crate::client_owner::ClientOwner;
use hellas_chain::client::RemoteLightClient;
use hellas_chain::{FinalizedWorkView as _, WorkBlocks, WorkChannelQuery};
use hellas_channel::model::acceptance::ChainNotReady;
use hellas_channel::model::offer::SignedPaidOffer;
use hellas_channel::model::setup::{ProviderChannelPolicy, WorkChannelDescriptor};
use hellas_channel::work::{
    ChannelObserver, ClientChannel as _, ClientService, JobProposal, PaidEndpoint, propose_work,
    resume_work_proposal,
};
use hellas_channel::work_handshake::{
    PaymentAdmission, SetupEndpoint, SetupService, send_setup_exchange,
};
use hellas_channel::work_open::{SetupAdvance, SetupProgress};
use hellas_channel::work_store::{SetupStore, StorageOutcome};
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
pub(crate) const OPEN_TIMEOUT: Duration = Duration::from_secs(5 * OBSERVATION_MAX_AGE.as_secs());

impl PaidClientError {
    pub(crate) fn storage_outcome(&self) -> Option<StorageOutcome> {
        use crate::client_owner::ClientOwnerError;
        use crate::transact::PurchaseError;
        use hellas_channel::work::{DeliverError, EndpointError, PaymentError, ProposeError};
        use hellas_channel::work_close::{CatchUpError, CloseError};
        use hellas_channel::work_handshake::SetupExchangeError;
        use hellas_channel::work_open::SetupDriveError;
        use hellas_channel::work_store::WorkStoreError;
        use hellas_client::work::CollectResultError;

        let store = match self {
            Self::JournalBusy { .. } | Self::Owner(ClientOwnerError::Locked(_)) => {
                return Some(StorageOutcome::Unavailable);
            }
            Self::Owner(ClientOwnerError::Storage(error)) => {
                return Some(error.outcome());
            }
            Self::Owner(
                ClientOwnerError::Sqlx(_) | ClientOwnerError::Purchase(PurchaseError::Commit(_)),
            )
            | Self::Purchase(PurchaseError::Commit(_))
            | Self::Endpoint(EndpointError::Poisoned)
            | Self::Propose(ProposeError::Endpoint(EndpointError::Poisoned)) => {
                return Some(StorageOutcome::Uncertain);
            }
            Self::Store(store)
            | Self::Propose(ProposeError::Store(store))
            | Self::Deliver(DeliverError::Store(store))
            | Self::Collect(CollectResultError::Deliver(DeliverError::Store(store)))
            | Self::Payment(PaymentError::Store(store))
            | Self::Setup(SetupExchangeError::Store(store))
            | Self::SetupDrive(SetupDriveError::Store(store))
            | Self::Close(CloseError::Store(store))
            | Self::CatchUp(
                CatchUpError::Store(store) | CatchUpError::Close(CloseError::Store(store)),
            ) => store,
            _ => return None,
        };
        match store {
            WorkStoreError::Storage(error) => Some(error.outcome()),
            _ => None,
        }
    }
}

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
        .map_err(|stop| match stop {
            crate::execution::RequestStopped::WriteInterrupted => {
                PaidClientError::Store(hellas_channel::work_store::StorageError::Poisoned.into())
            }
            _ => PaidClientError::Timeout { stage },
        })?;
    // Report the operation's expiry unless the stage lost confirmation of
    // a commit. That first error must reach same-operation recovery.
    match result {
        Err(error) if error.storage_outcome() == Some(StorageOutcome::Uncertain) => Err(error),
        Err(_) if deadline.is_some_and(|deadline| context.current() >= deadline) => {
            Err(PaidClientError::Timeout { stage })
        }
        result => result,
    }
}

#[cfg(test)]
#[tokio::test]
async fn a_paid_deadline_cannot_hide_an_uncertain_commit() {
    use hellas_channel::work_store::{StorageError, WorkStoreError};
    let context = hellas_channel::test_support::context();
    let mut open = Deadline::new(context.current());
    open.waiting = Some(PaidClientError::FundingTimeout { required: 1 });
    let result = within::<()>(&context, Some(open.at), "paid open", async {
        Err(PaidClientError::Store(StorageError::Poisoned.into()))
    })
    .await;
    assert!(matches!(
        open.finish(result),
        Err(PaidClientError::Store(WorkStoreError::Storage(
            StorageError::Poisoned
        )))
    ));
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

/// Only Apple evidence can satisfy an explicit app or build pin.
pub(crate) fn required_assurance(
    requested: hellas_rpc::Assurance,
    policy: &hellas_client::ApplePolicy,
) -> hellas_rpc::Assurance {
    if policy.has_explicit_pins() {
        hellas_rpc::Assurance::AppleAppAttest
    } else {
        requested
    }
}

/// The assurance and pins a target and a saved job require together.
pub(crate) fn combined_trust(
    assurance: hellas_rpc::Assurance,
    policy: &hellas_client::ApplePolicy,
    job: Option<&crate::job::Job>,
) -> Result<(hellas_rpc::Assurance, hellas_client::ApplePolicy), crate::job::JobError> {
    let policy = policy
        .narrowed(
            job.and_then(|job| job.require_apple_app_id.as_deref()),
            job.and_then(|job| job.require_apple_cdhash.as_deref()),
        )
        .map_err(|error| crate::job::JobError::Invalid(error.to_string()))?;
    let assurance = job.map_or(assurance, |job| assurance.max(job.assurance()));
    Ok((assurance, policy))
}

impl PaidWorkOptions {
    /// Hold every connection to what `job` was saved to require.
    pub(crate) fn require_job(
        &mut self,
        job: &crate::job::Job,
    ) -> Result<(), crate::job::JobError> {
        let (assurance, policy) = combined_trust(self.assurance, &self.apple_policy, Some(job))?;
        self.assurance = required_assurance(assurance, &policy);
        self.apple_policy = policy;
        Ok(())
    }

    /// The earlier of the caller's deadline and this session's `timeout`
    /// (or `default` without one), read once per operation.
    pub(crate) fn deadline(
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

    fn check_owner(&self, owner: &ClientOwner, settlement_key: &Secp256k1Signer) -> Result<()> {
        if owner.chain().as_path() != self.config.chain.as_path() {
            return Err(PaidClientError::InvalidOptions(
                "funding owner belongs to another chain directory",
            ));
        }
        if owner.delegate() != settlement_key.party_key() {
            return Err(PaidClientError::InvalidOptions(
                "funding delegate differs from the settlement key",
            ));
        }
        Ok(())
    }

    /// The trust every connection to the addressed provider must satisfy.
    pub fn trust(&self) -> hellas_client::ProviderTrustAnchor {
        self.provider.trust(
            required_assurance(self.assurance, &self.apple_policy),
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
    check_client_party(bundle, owner, signer.party_key())?;
    setup.propose_payment().await?;
    Ok(())
}

pub(crate) fn check_client_party(
    bundle: &hellas_channel::model::bundle::ChannelSetup,
    owner: hellas_auth::authority::PrincipalId,
    signer: hellas_kernel::Key,
) -> Result<()> {
    let party = bundle.parties().get(hellas_kernel::Side::A);
    if party.owner().to_bytes() != *owner.as_bytes() {
        return Err(PaidClientError::InputMismatch("client coin owner"));
    }
    if party.signer() != signer {
        return Err(PaidClientError::InputMismatch("client settlement identity"));
    }
    if party.payout_delegation().key() != Some(signer) {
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
    observer: Option<Arc<observers::ObservedChannel>>,
    needs_recovery: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaidChannelAdmission {
    Open,
    AwaitingSettlement,
    Settled,
}

impl Drop for PaidWorkSession {
    fn drop(&mut self) {
        // Dropping the sole client owner of a scoped session removes payment
        // authority; stop its observer.
        if let Some(observer) = &self.observer {
            observer.abort_scoped();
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
    signed: SignedPaidOffer,
    mut config: WorkConfig,
    remote: Option<RemoteLightClient>,
    daemon: Option<DaemonObserver>,
) {
    let close_at = if daemon.is_some() {
        CloseAt::AdmissionCutoff
    } else {
        CloseAt::Horizon
    };
    let mut routes = daemon.as_ref().and_then(|owner| owner.routes.clone());
    let mut last_published_validators: Vec<String> = config.chain.validators().to_vec();
    let mut blocks = remote.as_ref().map(RemoteLightClient::watch_finalized);
    let mut min_floor = remote
        .as_ref()
        .map_or(0, RemoteLightClient::verified_height);
    let mut chain = remote.map(WorkBlocks::new);
    let mut health = SourceHealth::default();
    let mut history = None;
    let mut history_source = None;
    let mut fresh_routes = true;
    loop {
        if let Some(routes) = &mut routes {
            let updated = routes.borrow_and_update().clone();
            if updated.validators() != last_published_validators.as_slice() {
                last_published_validators = updated.validators().to_vec();
                config.chain = updated;
                if let Some(current) = chain.take() {
                    min_floor = min_floor.max(current.client().verified_height());
                }
                blocks = None;
                fresh_routes = true;
            }
        }
        if let ObserverJournal::Channel(client) = &journal
            && let Ok(Some((floor, verified))) = client
                .with_state(|s| {
                    s.is_settled()
                        .then(|| (s.cursor().0, s.settlement().is_some()))
                })
                .await
        {
            if verified
                && let Err(error) = async {
                    funding::Binding::new(&signed)?
                        .close(&config.chain, floor)
                        .await
                }
                .await
            {
                if let Some(owner) = &daemon {
                    owner.fail(&error);
                } else {
                    tracing::warn!(%error,"wallet close requires reconciliation");
                }
                break;
            }
            if let Some(owner) = &daemon {
                owner.finish(floor).await;
            }
            break;
        }
        let mut permit = match &daemon {
            Some(owner) => Some(owner.permit().await),
            None => None,
        };
        let step: Result<()> = match (&journal, &chain) {
            (ObserverJournal::Setup(setup), Some(source)) => {
                let owner = daemon.as_ref().expect("armed setups have a daemon owner");
                let woke = context.current();
                let read = observe_setup(setup, source, None, Some(&mut health), &context, &config);
                match observer_read(&context, woke, read).await {
                    Ok(Some(store)) => {
                        let channel_floor = store.state().cursor().0;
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
                        let current = chain.take().expect("setup branch matched Some(source)");
                        let remote = current.client().clone();
                        min_floor = min_floor.max(channel_floor).max(remote.verified_height());
                        let deadline = context.current() + OBSERVATION_MAX_AGE;
                        if observers::check_mounted_floor(
                            &context,
                            deadline,
                            channel_floor,
                            &remote,
                        )
                        .await
                        {
                            chain = Some(current.with_min_height(min_floor));
                            continue;
                        }
                        blocks = None;
                        Err(hellas_chain::QueryError::StateUnavailable(
                            "mounted channel source behind or silent".into(),
                        )
                        .into())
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
                    min_floor = min_floor.max(floor);
                    if admission == PaidChannelAdmission::Settled {
                        continue;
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
        // Release the shared observation permit before waiting to reconnect or retry.
        drop(permit.take());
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
            let verified = chain
                .as_ref()
                .map_or(0, |chain| chain.client().verified_height());
            min_floor = min_floor.max(cursor).max(verified);
            let floor = health.reconnect_floor(cursor).max(min_floor);
            let deadline = context.current() + OBSERVATION_MAX_AGE;
            let rotate = !std::mem::replace(&mut fresh_routes, false);
            let reconnected = tokio::select! {
                result = observation_source(&mut config, &context, deadline, floor, rotate) => Some(result),
                () = route_changed(&mut routes) => None,
            };
            match reconnected {
                None => continue,
                Some(Ok(next)) => {
                    let first = chain.is_none();
                    min_floor = min_floor.max(next.verified_height());
                    blocks = Some(next.watch_finalized());
                    chain = Some(WorkBlocks::new(next).with_min_height(floor));
                    if first {
                        continue;
                    }
                }
                Some(Err(error)) => {
                    tracing::debug!(%error, "waiting for a verified remote chain source")
                }
            }
        }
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
            tokio::select! {
                () = async {
                    match client {
                        Some(client) => client.defense_requested().await,
                        None => std::future::pending().await,
                    }
                } => {},
                () = route_changed(&mut routes) => {},
            }
        })
        .await;
    }
}

/// Wait for a committed route publication, disabling the watch cleanly if its
/// sender closes so reconnects and polling never wake early or stall.
async fn route_changed(
    routes: &mut Option<tokio::sync::watch::Receiver<hellas_chain::chain_dir::ChainDir>>,
) {
    match routes {
        Some(rx) => {
            if rx.changed().await.is_err() {
                *routes = None;
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// A failed certified read or an aged tip requires a fresh source at the observer's floor.
async fn observation_source(
    config: &mut WorkConfig,
    context: &commonware_runtime::tokio::Context,
    deadline: std::time::SystemTime,
    floor: u64,
    rotate: bool,
) -> std::result::Result<RemoteLightClient, hellas_chain::QueryError> {
    if rotate {
        config.chain.rotate_validators();
    }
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

/// Reopening a tracked purchase can finish its own signed split. A target
/// binding alone carries no permission to allocate or replay a split.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenFunding {
    Fresh,
    Replay([u8; 16]),
    Retained,
}

impl OpenFunding {
    fn replay(self) -> Option<[u8; 16]> {
        match self {
            Self::Replay(id) => Some(id),
            Self::Fresh | Self::Retained => None,
        }
    }
}

pub(crate) struct OpenIntent<'a> {
    pub(crate) job: Option<Box<crate::job::Job>>,
    pub(crate) funding: OpenFunding,
    pub(crate) quote: Option<PaidQuote>,
    pub(crate) channels: Option<&'a Arc<ProviderChannels>>,
    pub(crate) before_open: Option<crate::client_owner::FundingBinding<'a>>,
    /// Set before this open asks to fund, or signs a channel payment.
    pub(crate) signing: Option<&'a AtomicBool>,
}

/// The empty content recovered jobs without a program read.
fn empty_content() -> (LocalStore, Scope) {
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
    /// Exercise the live transport and payment driver against an already mounted test channel.
    #[cfg(feature = "integration-tests")]
    pub fn for_test(
        args: PaidWorkOptions,
        endpoint: Endpoint,
        setup_id: SetupId,
        descriptor: WorkChannelDescriptor,
        policy: ProviderChannelPolicy,
        client: ClientService,
    ) -> Self {
        let dialer = Arc::new(ProviderDialer::new(
            args.provider.node,
            args.provider_addrs.clone(),
            endpoint,
            args.trust(),
            args.context.clone(),
        ));
        Self {
            provider_assurance: hellas_rpc::Assurance::ProducerSigned,
            args,
            setup_id,
            descriptor,
            policy,
            dialer,
            client,
            observer: None,
            needs_recovery: true,
        }
    }

    pub(crate) fn managed_channel(&self) -> Option<Arc<observers::ObservedChannel>> {
        self.observer.clone()
    }

    #[cfg(test)]
    pub(crate) fn client_for_test(&self) -> ClientService {
        self.client.clone()
    }

    #[cfg(test)]
    pub(crate) fn set_observer_for_test(
        &mut self,
        observer: Option<Arc<observers::ObservedChannel>>,
    ) {
        self.observer = observer;
    }

    pub(crate) async fn admission(&self) -> Result<PaidChannelAdmission> {
        self.with_state(PaidChannelAdmission::of).await
    }

    pub(crate) fn chain(&self) -> &hellas_chain::chain_dir::ChainDir {
        &self.args.config.chain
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
        let (job, open_funding) = match mode {
            SessionOpenMode::Any => (None, OpenFunding::Fresh),
            SessionOpenMode::Job(job) => (Some(Box::new(job.clone())), OpenFunding::Fresh),
            SessionOpenMode::Retained => (None, OpenFunding::Retained),
        };
        Self::open_inner(
            args,
            endpoint,
            settlement_key,
            owner,
            OpenIntent {
                job,
                funding: open_funding,
                quote: None,
                channels: None,
                before_open: None,
                signing: None,
            },
            funding,
            None,
        )
    }

    /// For a fresh split, `before_open` runs after admission and approval,
    /// before signing. A binding failure preserves the reservation for retry.
    /// The earlier of the caller's deadline and the session's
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
        args.validate()?;
        args.check_owner(&owner, &settlement_key)?;
        if let Some(job) = intent.job.as_deref() {
            args.require_job(job)?;
            job.validate_content().await?;
        }
        let context = &*args.context;
        let config = &args.config;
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
        check_client_party(
            &signed.offer().proposal,
            owner.principal(),
            settlement_key.party_key(),
        )?;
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
        if intent.channels.is_none()
            && let Some(bind) = intent.before_open.take()
        {
            // Funding consumed the callback before signing. A remaining callback
            // attaches to a retained setup without replacing a saved reservation.
            bind(None).await?;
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
            observer: Some(channel),
            needs_recovery: true,
        };
        let selected = match setup {
            SessionSetup::Observed(channel) => {
                drop(_opening);
                owner
                    .claim(args.provider, setup_id, bundle.funding())
                    .await?;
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
        owner
            .claim(args.provider, setup_id, bundle.funding())
            .await?;
        if setup.state().revision() == Some(1) {
            if let Some(signing) = intent.signing {
                signing.store(true, Ordering::Release);
            }
            propose_client_payment(&mut setup, owner.principal(), &settlement_key).await?;
        } else {
            check_client_party(bundle, owner.principal(), settlement_key.party_key())?;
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
        let (client, channel) = observers::mount_scoped_channel(
            &setup_service,
            &policy,
            chain,
            remote,
            &args,
            settlement_key,
            signed,
            open,
        )
        .await?;
        // No suspension between giving the observer ownership and returning it.
        Ok(attached(client, channel))
    }

    /// Identifies this channel's retained setup for settlement recovery.
    pub const fn setup_id(&self) -> SetupId {
        self.setup_id
    }

    /// After draining jobs, join a scoped observer and release its journal.
    /// Resident daemon sessions borrow the journal from their channel observer.
    pub async fn shutdown(&mut self) {
        if let Some(observer) = self.observer.take() {
            if !observer.is_scoped() {
                return;
            }
            observer.shutdown_scoped().await;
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
        certified: bool,
    ) -> Result<bool> {
        let payable = self
            .client
            .with_state(|state| {
                // A Certified terminal may have committed before the provider
                // received its certificate. pay_on resends exactly those bytes.
                state
                    .payment(work)
                    .is_some_and(|p| p.certificate.payer == state.side())
                    || (!certified
                        && !state.is_closing()
                        && state.job_by_id(work).is_some_and(|job| {
                            job.phase() == hellas_channel::work_store::JobPhase::Verified
                                && job.result().is_some_and(|(result, _)| {
                                    result.outcome
                                        == hellas_channel::model::work::WorkResultOutcome::Finished
                                })
                        }))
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
        let prepared = crate::transact::begin(self, job, signer, purchase).await?;
        self.needs_recovery = true;
        let content = job.content();
        Ok(self
            .deliver(prepared, &content, job.source_hints(), None, Some(proposed))
            .await?)
    }

    /// Continue the exact proposal `purchase` recorded for `job`, its original
    /// input. The catalog holds that proposal before the channel does, so an
    /// interrupted one may still be unsent and goes out under the same nonce.
    /// `None` means the channel used the nonce and no longer holds the work.
    pub(crate) async fn resume_job(
        &mut self,
        job: &crate::job::Job,
        signer: &hellas_auth::ProducerSigningKey,
        proposed: &Arc<AtomicBool>,
        purchase: &crate::transact::Purchase,
    ) -> std::result::Result<Option<PaidDelivery>, crate::transact::TransactError> {
        let Some((nonce, request)) = purchase.proposal(self.descriptor.channel().id())? else {
            return Ok(None);
        };
        let prepared = crate::transact::prepare(self, job, signer, nonce, Some(purchase))?;
        if prepared.request.commitment()?.digest() != request {
            return Err(crate::transact::PurchaseError::Identity.into());
        }
        let accepted = purchase.work_id();
        let (work, next) = self
            .with_state(|state| {
                let work = state
                    .jobs_paid_by(state.side())
                    .find(|held| {
                        held.authorization().proposal_nonce == nonce
                            && held.authorization().request_commitment == request
                            && accepted.is_none_or(|work| work == held.work_id())
                    })
                    .map(|held| held.work_id());
                let last = state.proposal_nonce_high_water(state.side());
                (work, last.checked_add(1))
            })
            .await?;
        if work.is_none() && (accepted.is_some() || next != Some(nonce)) {
            return Ok(None);
        }
        self.needs_recovery = true;
        let content = job.content();
        let delivery = self
            .deliver(prepared, &content, job.source_hints(), work, Some(proposed))
            .await?;
        Ok(Some(delivery))
    }

    /// Check `prepared` against this channel, then propose it, or resume the
    /// `retained` job it belongs to.
    async fn deliver(
        &mut self,
        prepared: PreparedInvocation,
        content: &(LocalStore, Scope),
        hints: &hellas_store::content::SourceHints,
        retained: Option<hellas_auth::Digest>,
        proposed: Option<&Arc<AtomicBool>>,
    ) -> Result<PaidDelivery> {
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
        propose_paid_job(
            self.setup_id,
            prepared,
            content,
            &self.dialer,
            &self.args,
            &mut self.client,
            &ready,
            retained,
            proposed,
            hints,
        )
        .await
    }

    #[cfg(any(test, feature = "integration-tests"))]
    pub(crate) fn context_for_test(&self) -> Arc<commonware_runtime::tokio::Context> {
        self.args.context.clone()
    }

    /// Run one prepared request that no job or purchase tracks.
    #[cfg(any(test, feature = "integration-tests"))]
    pub async fn run_for_test(
        &mut self,
        prepared: PreparedInvocation,
        content: &(LocalStore, Scope),
        progress: Option<hellas_channel::work::PaidProgress>,
    ) -> Result<PaidWorkResult> {
        self.needs_recovery = true;
        let delivery = self
            .deliver(prepared, content, &Default::default(), None, None)
            .await?;
        let result = delivery
            .collect(progress.as_ref(), None, None, None)
            .await?;
        self.pay(result).await
    }

    /// Cloned backends share a session slot. A different pin policy needs
    /// its own dialer so every subsequent connection enforces those pins.
    pub(crate) fn matches_trust(&self, options: &PaidWorkOptions) -> bool {
        self.args.provider == options.provider
            && self.args.apple_policy == options.apple_policy
            && self.provider_assurance
                >= required_assurance(options.assurance, &options.apple_policy)
    }

    pub(crate) fn assurance(&self) -> hellas_rpc::Assurance {
        self.provider_assurance
    }

    /// The enrollment checked at session open can be verified again offline.
    pub(crate) fn apple_enrollment(&self) -> Option<&hellas_rpc::ProviderEnrollmentBundle> {
        let provider = &self.observer.as_ref()?.signed.offer().provider;
        (self.provider_assurance == hellas_rpc::Assurance::AppleAppAttest).then_some(provider)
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

    /// Finish what earlier requests left on this channel: resend its last
    /// payment, then collect and pay for each retained job that still can be.
    /// This proposes no new work.
    pub async fn recover_retained(&mut self) -> Result<()> {
        if !self.needs_recovery || self.with_state(|state| state.is_closing()).await? {
            return Ok(());
        }
        let Self {
            provider_assurance,
            args,
            descriptor,
            setup_id,
            policy,
            dialer,
            client,
            ..
        } = self;
        // A fresh job still depends on the provider seeing the preceding
        // certificate. A lost acknowledgement never requires fresh admission:
        // these exact certificate bytes are already durable on the client.
        let last = client
            .with_state(|state| {
                state
                    .last_payment(state.side())
                    .map(|payment| payment.work_id)
            })
            .await?;
        if let Some(work_id) = last {
            pay_on(dialer, client, work_id).await?;
        }
        let ready = fresh_readiness(args, client).await?;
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
                            result.outcome == hellas_channel::model::work::WorkResultOutcome::Failed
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
                    .map(|job| (job.work_id(), job.authorization().request_commitment))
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
        let journals = args.journal_root();
        for (work, request) in pending {
            // Only the tracked driver can commit its delivery before payment.
            if is_tracked(&journals, descriptor.channel().id(), request)? {
                continue;
            }
            let recovered = {
                let mut endpoint = client.client().await?;
                let settled = endpoint.state().job_by_id(work).is_some_and(|job| {
                    job.phase() == hellas_channel::work_store::JobPhase::Verified
                        || job.result().is_some_and(|(result, _)| {
                            result.outcome == hellas_channel::model::work::WorkResultOutcome::Failed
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
                        && result.outcome == hellas_channel::model::work::WorkResultOutcome::Failed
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
                    .map(|input| RecoveredJob::Replay(job.work_id(), job.phase(), Box::new(input)))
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
                empty_content()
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
            let result = async {
                let delivery = propose_paid_job(
                    *setup_id,
                    pending,
                    &job_content,
                    dialer,
                    args,
                    client,
                    &ready,
                    Some(work_id),
                    None,
                    &Default::default(),
                )
                .await?;
                let result = delivery.collect(None, None, None, None).await?;
                if result.payable {
                    pay_on(dialer, client, result.work_id).await?;
                }
                Ok(())
            }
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
        self.refresh_recovery().await
    }

    /// Keep recovery armed only while this channel holds work it could finish.
    async fn refresh_recovery(&mut self) -> Result<()> {
        self.needs_recovery = self
            .client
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
        Ok(())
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

fn is_tracked(
    journals: &StoreLocation,
    channel: hellas_auth::Digest,
    request: hellas_auth::Digest,
) -> Result<bool> {
    use hellas_channel::work_store::channel::purchase::PurchaseTracking;
    Ok(PurchaseTracking::new(journals, channel, request)
        .registered()
        .map_err(crate::transact::PurchaseError::from)?)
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
    retained: Option<hellas_auth::Digest>,
    proposed: Option<&Arc<AtomicBool>>,
    hints: &hellas_store::content::SourceHints,
) -> Result<PaidDelivery> {
    let proposal = JobProposal {
        prepared_input: prepared,
    };
    let existing = match retained {
        Some(work_id) => {
            let phase = client
                .with_state(|state| state.job_by_id(work_id).map(|job| job.phase()))
                .await?
                .ok_or(PaidClientError::MissingState("retained job"))?;
            if let Some(proposed) = proposed {
                proposed.store(true, Ordering::Release);
            }
            client
                .restore_input(work_id, ready, &proposal.prepared_input)
                .await?;
            Some((work_id, phase))
        }
        None => None,
    };
    let (work_id, collected) = match existing {
        Some((work_id, hellas_channel::work_store::JobPhase::HalfSigned)) => (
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
        Some((
            work_id,
            hellas_channel::work_store::JobPhase::Ready
            | hellas_channel::work_store::JobPhase::Verified,
        )) => {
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
            let finding = client
                .with_state(|state| purchase.accepted(state))
                .await??;
            purchase.note(finding).await?;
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
                purchase.unpaid(work_id).await?;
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

pub(super) fn open_floor(
    setups: &offer::RetainedSetups,
    channels: Option<&Arc<ProviderChannels>>,
) -> (Option<u64>, u64) {
    let retained_floor = setups.floor();
    let floor = setups
        .settled_floor()
        .max(channels.map_or(0, |channels| channels.floor()))
        .max(retained_floor.unwrap_or(0));
    (retained_floor, floor)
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
            funding::check_inventory(owner, args.provider).await?;
            // Retained journals can already depend on a height a fast validator
            // has not reached. Establish that floor before a source is chosen;
            // recovery reads below it would only be refused by the same guard.
            let setups =
                offer::RetainedSetups::lookup(args, owner.principal(), owner.delegate()).await?;
            let (retained_floor, mut floor) = open_floor(&setups, self.channels);
            let retained = if retained_floor.is_some() {
                let remote =
                    crate::client_chain::connect_at(config, context, open.at, floor).await?;
                open.chain = Some(remote.clone());
                let chain = WorkBlocks::new(remote.clone()).with_min_height(floor);
                setups
                    .select(&chain, owner, &mut floor)
                    .await?
                    .map(|(store, offer)| (remote, store, offer))
            } else {
                None
            };
            let (remote, store, signed) = match retained {
                Some((remote, store, signed)) => {
                    if let OpenFunding::Replay(id) = self.funding {
                        let duty = crate::client_owner::duty(
                            &config.chain,
                            owner.principal(),
                            owner.delegate(),
                            args.provider,
                            store.state().setup_id(),
                        )
                        .await?;
                        if duty.reservation.as_deref() != Some(id.as_slice()) {
                            return Err(PaidClientError::InputMismatch(
                                "attempt funding reservation",
                            ));
                        }
                    }
                    (remote, store, signed)
                }
                None if self.funding == OpenFunding::Retained => {
                    return Err(PaidClientError::NoRetainedChannel);
                }
                None => {
                    if let OpenFunding::Replay(id) = self.funding {
                        owner
                            .check_replay(args.provider.node, id, funding.approval.as_deref())
                            .await?;
                    }
                    // Funding decisions rest on a recent certified tip at or
                    // above the journal and settled floor; the quote's own
                    // height is waited for at each tip below.
                    let (remote, _) =
                        crate::client_chain::connect_recent(config, context, open.at, floor)
                            .await?;
                    open.chain = Some(remote.clone());
                    // Expiring a retained offer can restore a pending split.
                    // Requote with its original delegation in that case.
                    let cached = match self.quote.take().filter(|_| retained_floor.is_none()) {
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
                    let terms = &quote.quote.terms;
                    let cutoff = crate::client_owner::funding_cutoff(terms.timing, terms.horizon);
                    let signed = Box::pin(offer::fund_offer(
                        args,
                        endpoint,
                        settlement_key,
                        owner,
                        &remote,
                        quote,
                        crate::client_owner::FundingControls {
                            context: args.context.clone(),
                            cutoff,
                            approval: funding.approval.as_deref(),
                            committed: self.signing,
                            replay: self.funding.replay(),
                            before_sign: self.before_open.take(),
                        },
                        open,
                    ))
                    .await?;
                    check_client_party(
                        &signed.offer().proposal,
                        owner.principal(),
                        settlement_key.party_key(),
                    )?;
                    signed.check()?;
                    args.trust().verify_enrollment(&signed.offer().provider)?;
                    owner.stage(args.provider, &signed).await?;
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
            let chain = WorkBlocks::new(remote.clone()).with_min_height(floor);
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

/// One step of a setup on certified state. With `blocks`, the read waits for
/// the source to apply the state it asks for; without, a source that cannot
/// answer it fails the step.
async fn observe_setup(
    setup: &SetupService,
    chain: &(impl hellas_chain::FinalizedWorkView + hellas_channel::work_close::TxSink),
    blocks: Option<&mut hellas_chain::client::FinalizedBlocks>,
    health: Option<&mut SourceHealth>,
    context: &commonware_runtime::tokio::Context,
    config: &WorkConfig,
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
    if mounted.is_some() {
        funding::mounted(&config.chain, &setup.state().await?).await?;
    }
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

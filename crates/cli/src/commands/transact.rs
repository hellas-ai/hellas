//! Job folders and helpers share the SDK transaction and its existing journals.
use crate::stdio::{Sink, line, note, show};
use anyhow::{Context as _, bail, ensure};
use clap::Args;
use commonware_runtime::Clock as _;
use hellas_attestation::{AppleAppId, AppleCdHash, ApplePolicy, AttestationError};
use hellas_auth::{Digest, authority::ResourceId, hash_tuple};
use hellas_client::fetch::FetchProduct;
use hellas_client::model::{ModelPackage, ModelRequest, ModelResponse};
use hellas_rpc::Assurance;
use hellas_rpc::fetch::FetchTarget;
use hellas_rpc::protocol::invocation::InvocationPolicy;
use hellas_rpc::protocol::invocation::output::{FailureReason, Outcome};
use hellas_sdk::daemon_config::PaidAcceptance;
use hellas_sdk::{
    job::{Job, JobInput},
    node::{
        ChannelRef, Completed, ExecutionError, OperationId, Ownership, PurchaseIntent,
        RequestStopped, RunOptions, Stop,
    },
    paid_client::{PaidQuote, SessionFundingOptions},
};
use std::{
    io::Write as _,
    net::SocketAddr,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

mod client;
mod run;
mod transcribe;
use run::RunArgs;
use transcribe::TranscribeArgs;
mod image;
use image::ImageArgs;
mod text;
use text::TextArgs;
mod speak;
use speak::SpeakArgs;
mod decide;
use decide::DecideArgs;
#[cfg(test)]
mod tests;

#[derive(clap::Subcommand)]
pub enum JobCommand {
    /// Execute a reusable job folder, or settle its provider channels.
    Transact(TransactArgs),
    /// Buy an HTTPS Fetch using the same job and payment path.
    Fetch(FetchArgs),
    /// Buy one call of a Catena program using the same job and payment path.
    Run(RunArgs),
    /// Synthesize a WAV with a client-rendered speech job.
    Speak(SpeakArgs),
    /// Transcribe one WAV with a client-rendered Whisper job.
    Transcribe(TranscribeArgs),
    /// Answer one prompt with a client-rendered Qwen text job.
    Text(TextArgs),
    /// Answer one decision request with a client-rendered d1 job.
    Decide(DecideArgs),
    /// Generate one PNG with a client-rendered Flux job.
    Image(ImageArgs),
}
impl JobCommand {
    /// Claims standard input for a command that reads its own input there,
    /// before any secret flag can claim it.
    pub fn claim_stdin(&mut self) -> std::io::Result<()> {
        match self {
            Self::Decide(args) => args.claim_stdin(),
            Self::Speak(args) => args.claim_stdin(),
            _ => Ok(()),
        }
    }

    pub async fn run(self, context: Context) -> super::CliResult<()> {
        context
            .command(async {
                match self {
                    Self::Transact(args) => run(args, &context).await,
                    Self::Run(args) => run::run(args, &context).await,
                    Self::Fetch(args) => fetch(args, &context).await,
                    Self::Speak(args) => speak::speak(args, &context).await,
                    Self::Transcribe(args) => transcribe::transcribe(args, &context).await,
                    Self::Text(args) => text::text(args, &context).await,
                    Self::Decide(args) => decide::decide(args, &context).await,
                    Self::Image(args) => image::image(args, &context).await,
                }
            })
            .await
    }
}

/// `ENROLLMENT_ID@NODE_ID`, optionally followed by `@IP:PORT`.
#[derive(Clone, Debug)]
pub struct Provider {
    pub address: hellas_sdk::client::ProviderAddress,
    pub addresses: Vec<SocketAddr>,
}
impl std::str::FromStr for Provider {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, direct) = value
            .match_indices('@')
            .nth(1)
            .map_or((value, None), |(at, _)| {
                (&value[..at], Some(&value[at + 1..]))
            });
        Ok(Self {
            address: address.parse()?,
            addresses: direct
                .map(str::parse)
                .transpose()
                .context("invalid provider @IP:PORT")?
                .into_iter()
                .collect(),
        })
    }
}

pub(crate) fn duration(value: &str) -> Result<Duration, String> {
    duration_millis(value).map(|ms| Duration::from_millis(ms.get()))
}

fn duration_millis(value: &str) -> Result<NonZeroU64, String> {
    let (digits, scale) = if let Some(value) = value.strip_suffix("ms") {
        (value, 1)
    } else if let Some(value) = value.strip_suffix('s') {
        (value, 1000)
    } else if let Some(value) = value.strip_suffix('m') {
        (value, 60_000)
    } else if let Some(value) = value.strip_suffix('h') {
        (value, 3_600_000)
    } else if let Some(value) = value.strip_suffix('d') {
        (value, 86_400_000)
    } else {
        return Err("duration needs a unit: ms, s, m, h or d".into());
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .and_then(NonZeroU64::new)
        .ok_or_else(|| "duration must be positive and bounded".into())
}

#[derive(Clone, Debug)]
struct SourceHint {
    id: hellas_rpc::ContentId,
    source: hellas_store::content::Locator,
}

impl std::str::FromStr for SourceHint {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (id, source) = value
            .split_once('=')
            .context("source hint must be CONTENT_ID=LOCATOR")?;
        Ok(Self {
            id: id.parse()?,
            source: source.parse()?,
        })
    }
}

#[derive(Clone, Debug, Args)]
pub struct ClientArgs {
    /// Offer another source for an object in this job's content closure. Repeat for alternatives.
    #[arg(long = "source-hint", value_name = "CONTENT_ID=LOCATOR")]
    source_hints: Vec<SourceHint>,

    /// Provider address ENROLLMENT_ID@NODE_ID, optionally followed by @IP:PORT.
    /// Paid work requires it; --access derives it from the signed offer.
    #[arg(long)]
    provider: Option<Provider>,
    /// Additional direct UDP addresses for the provider.
    #[arg(long = "address", value_delimiter = ',')]
    addresses: Vec<SocketAddr>,
    /// Wall-clock deadline for quote, funding, execution and payment.
    /// Without it, wait until the job is done.
    #[arg(long, value_parser = duration)]
    timeout: Option<Duration>,
    /// Refuse a provider whose payment deadline is more than this many
    /// finalized blocks after a job's proposal.
    #[arg(long, requires = "provider", conflicts_with = "access", default_value_t = PaidAcceptance::default().max_payment_blocks)]
    max_payment_blocks: NonZeroU64,
    /// Maximum unilateral wait after a contest starts, in finalized blocks.
    #[arg(long, requires = "provider", conflicts_with = "access", default_value_t = PaidAcceptance::default().max_close_window)]
    max_close_window: u64,
    /// Most finalized blocks from now to the channel's horizon.
    #[arg(long, requires = "provider", conflicts_with = "access", default_value_t = PaidAcceptance::default().max_horizon_blocks)]
    max_horizon_blocks: u64,
    /// Most this buyer funds one channel with, collateral and fees included.
    /// Defaults to --max-deposit plus 100 jobs at the quoted price. Zero
    /// reuses an open channel and never funds a new one.
    #[arg(long, requires = "provider", conflicts_with = "access")]
    max_funding: Option<u64>,
    /// Most collateral the buyer posts. Zero posts none.
    #[arg(long, requires = "provider", conflicts_with = "access", default_value_t = PaidAcceptance::default().max_deposit)]
    max_deposit: u64,
    /// Maximum penalty the buyer accepts for missing an answer.
    #[arg(long, requires = "provider", conflicts_with = "access", default_value_t = PaidAcceptance::default().max_miss_penalty)]
    max_miss_penalty: u64,
    /// Minimum filing opportunity, in blocks, on a secured channel.
    #[arg(long, requires = "provider", conflicts_with = "access", default_value_t = PaidAcceptance::default().min_filing_blocks)]
    min_filing_blocks: u64,
    /// Shortest real time the provider's response window must span, judged
    /// from observed block production. Defaults to the watcher's poll interval.
    #[arg(long, requires = "provider", conflicts_with = "access", value_parser = duration_millis)]
    min_response_wait: Option<NonZeroU64>,
    /// Least the provider forfeits for a proven violation of a job.
    #[arg(long, requires = "provider", conflicts_with = "access", default_value_t = PaidAcceptance::default().min_provider_violation_penalty)]
    min_provider_violation_penalty: u64,
    /// Accept counterparty terms whose deposit does not fully deter all simultaneous faults.
    #[arg(long, requires = "provider", conflicts_with = "access")]
    allow_uncovered_deposit: bool,
    /// Wait for channel settlement after the job.
    #[arg(long)]
    settle: bool,
    /// Deliberately purchase again after a paid result was lost.
    #[arg(long)]
    buy_again: bool,
    /// Validator WebSocket URL; repeat to override the selected chain defaults.
    #[arg(long = "validator")]
    validators: Vec<String>,
    /// Required provider assurance.
    #[arg(long, value_enum)]
    assurance: Option<Assurance>,
    /// Accepted Apple team and bundle ID. Repeat for additional apps.
    #[arg(long, value_name = "ID")]
    require_apple_app_id: Option<Vec<AppleAppId>>,
    /// Accepted Apple CDHash. Repeat for additional builds.
    #[arg(long, value_name = "HEX")]
    require_apple_cdhash: Option<Vec<AppleCdHash>>,
}

#[derive(Debug, Args)]
pub struct TransactArgs {
    #[command(flatten)]
    client: ClientArgs,
    /// Unsigned hellas.job.v1 folder. Omit only with --settle.
    #[arg(long, required_unless_present = "settle", value_name = "DIR")]
    job: Option<PathBuf>,
    /// Write the signed transcript and decoded outputs to this directory.
    #[arg(short = 'o', long = "output", requires = "job", value_name = "DIR")]
    output: Option<PathBuf>,
    #[command(flatten)]
    target: TargetArgs,
}

/// Where a job runs: paid under `--provider`, granted under `--access`, or,
/// with local compute, on this machine.
#[derive(Debug, Args)]
#[cfg_attr(
    not(feature = "compute"),
    command(group(clap::ArgGroup::new("execution_target").required(true).multiple(true).args(["provider", "access"])))
)]
#[cfg_attr(
    feature = "compute",
    command(group(clap::ArgGroup::new("execution_target").required(true).multiple(true).args(["provider", "access", "local"])))
)]
pub(super) struct TargetArgs {
    /// The access file someone shared with you (`hellas share`); the job runs
    /// under its grant on the sharing node.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["settle", "buy_again", "validators", "addresses"])]
    access: Option<PathBuf>,
    /// Select a resource ID when the access file's offer has several.
    #[arg(long, requires = "access")]
    resource: Option<ResourceId>,
    /// File that keeps a durable attempt's ID (default: the attempt for this offer and job).
    #[arg(long, requires = "access", value_name = "FILE")]
    attempt: Option<PathBuf>,
    /// Run on this machine's executor under your own limits; nothing is
    /// paid, granted or tracked.
    #[cfg(feature = "compute")]
    #[arg(long, conflicts_with_all = ["access", "provider", "backend", "settle", "buy_again", "validators", "addresses", "require_apple_app_id", "require_apple_cdhash", "assurance", "source_hints"])]
    local: bool,
    #[cfg(feature = "compute")]
    #[command(flatten)]
    native: crate::compute::LocalArgs,
    /// The registered renderer (evaluator id) remote jobs are rendered for,
    /// as `hellas program --backend` takes; local jobs render for this
    /// machine's GPU runtime.
    #[arg(long, value_name = "EVALUATOR")]
    backend: Option<String>,
}

#[derive(Debug, Default, Args)]
struct FetchProductArgs {
    /// Buy the named resource operation.
    #[arg(long)]
    fetch_resource: Option<ResourceId>,
    /// Buy generic HTTP egress without a seller credential.
    #[arg(long, conflicts_with = "fetch_resource")]
    generic: bool,
}
impl FetchProductArgs {
    fn product(&self) -> FetchProduct {
        match (self.fetch_resource, self.generic) {
            (Some(resource), _) => FetchProduct::Resource(resource),
            (None, true) => FetchProduct::Generic,
            (None, false) => FetchProduct::Any,
        }
    }
}

#[derive(Debug, Args)]
pub struct FetchArgs {
    url: String,
    #[command(flatten)]
    product: FetchProductArgs,
    #[command(flatten)]
    client: ClientArgs,
    /// Pay the provider named by --provider its quoted price per job, at most MAX.
    #[arg(long, value_name = "MAX", requires = "provider", conflicts_with = "access", value_parser = clap::value_parser!(u64).range(1..))]
    pay: Option<u64>,
    #[arg(short = 'X', long, default_value = "GET")]
    method: String,
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,
    /// Request body, as @FILE.
    #[arg(long)]
    data: Option<String>,
    #[arg(long)]
    max_response_bytes: Option<u32>,
    /// The Fetch contract this request must run under: `http`, the HTTPS
    /// contract built into this release, or an exact contract JSON file. It is
    /// never taken from the provider's quote.
    #[arg(long, value_name = "http|FILE")]
    contract: String,
    /// DER trust anchor; repeat for private HTTPS roots.
    #[arg(long = "tls-root", value_name = "FILE")]
    tls_roots: Vec<PathBuf>,
    /// SHA-256 of the leaf certificate's DER SPKI; repeat for several pins.
    #[arg(long = "spki-sha256")]
    spki_sha256: Vec<String>,
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output: Option<PathBuf>,
    /// Save the job here. By default, the client names the folder from
    /// the job and its consumer requirements.
    #[arg(long, value_name = "DIR")]
    save_job: Option<PathBuf>,
    #[command(flatten)]
    target: TargetArgs,
}

use hellas_sdk::home::Home as Context;
use hellas_sdk::node::{PaidTargetSpec, Target, TargetSpec};

impl ClientArgs {
    fn paid_provider(&self) -> super::CliResult<&Provider> {
        self.provider
            .as_ref()
            .context("paid execution requires --provider")
    }

    fn paid_spec(
        &self,
        price: u64,
        assurance: Assurance,
        chain: hellas_chain::chain_dir::ChainDir,
    ) -> super::CliResult<PaidTargetSpec> {
        let provider = self.paid_provider()?;
        Ok(PaidTargetSpec::new(
            chain,
            provider.address,
            provider
                .addresses
                .iter()
                .chain(&self.addresses)
                .copied()
                .collect(),
            assurance,
            self.apple_policy()?,
            price,
            PaidAcceptance {
                max_payment_blocks: self.max_payment_blocks,
                max_close_window: self.max_close_window,
                max_horizon_blocks: self.max_horizon_blocks,
                max_funding: self.max_funding,
                max_deposit: self.max_deposit,
                max_miss_penalty: self.max_miss_penalty,
                min_filing_blocks: self.min_filing_blocks,
                min_response_wait_ms: self
                    .min_response_wait
                    .unwrap_or(PaidAcceptance::default().min_response_wait_ms),
                min_provider_violation_penalty: self.min_provider_violation_penalty,
                allow_uncovered_deposit: self.allow_uncovered_deposit,
            }
            .into(),
            self.timeout,
            None,
        ))
    }

    /// Save `job` under the client state, and in `save` when it names a folder.
    /// `request` then binds the saved job to what was asked, so a retry continues
    /// it. The caller owns that request.
    async fn save_job(
        &self,
        chain: &hellas_chain::chain_dir::ChainDir,
        job: Job,
        save: Option<PathBuf>,
        request: Option<&(PathBuf, Digest)>,
    ) -> super::CliResult<(Job, PathBuf)> {
        let job = job.with_requirements(
            self.assurance.unwrap_or_default(),
            self.require_apple_app_id.clone(),
            self.require_apple_cdhash.clone(),
        )?;
        let folder = job.folder_digest().to_string();
        let mut directory = jobs(chain).join(&folder);
        if save.is_none() || request.is_some() {
            chain.persist_if_missing()?;
            job.save(&directory).await?;
        }
        if let Some(save) = save {
            job.save(&save).await?;
            directory = save;
        }
        if let Some((request, asked)) = request {
            let durability = chain.client().durability();
            let bound = format!("{folder} {asked}");
            durability.write_atomically(request, ".writing", bound.as_bytes())?;
        }
        note(format!("job: {}", directory.display()));
        Ok((job, directory))
    }

    /// `channel` through this command's validators and trust.
    fn reach(&self, channel: ChannelRef) -> super::CliResult<ChannelRef> {
        let assurance = self.assurance.unwrap_or_default().max(channel.assurance());
        Ok(channel
            .with_validators(self.validators.clone())
            .with_trust(assurance, self.apple_policy()?))
    }

    fn apple_policy(&self) -> Result<ApplePolicy, AttestationError> {
        ApplePolicy::from_requirements(
            self.require_apple_app_id.as_deref(),
            self.require_apple_cdhash.as_deref(),
        )
    }
}

#[cfg(test)]
use hellas_client::grant::select_policy;

fn interrupted() -> anyhow::Error {
    anyhow::anyhow!("interrupted; rerun to continue")
}

/// What ends the whole command early: `--timeout` on the command's clock, or
/// Ctrl-C. Without either, wait until it is done.
struct Limits<'a> {
    context: &'a commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
    stop: Stop,
}
impl Limits<'_> {
    /// Refuse the next step once the deadline has passed.
    fn check(&self) -> super::CliResult<()> {
        match self.deadline {
            Some(deadline) if self.context.current() >= deadline => {
                Err(ExecutionError::Stopped(RequestStopped::Deadline).into())
            }
            _ => Ok(()),
        }
    }

    async fn deadline<T>(
        &self,
        work: impl Future<Output = super::CliResult<T>>,
    ) -> super::CliResult<T> {
        self.check()?;
        hellas_sdk::node::within(self.context, self.deadline, work)
            .await
            .map_err(ExecutionError::Stopped)?
    }

    /// A step that leaves nothing running when either limit abandons it.
    async fn step<T>(
        &self,
        work: impl Future<Output = super::CliResult<T>>,
    ) -> super::CliResult<T> {
        tokio::select! {
            biased;
            () = self.stop.clone() => Err(interrupted()),
            result = self.deadline(work) => result,
        }
    }

    /// Show a finished result. The Ctrl-C that ended its work still shows it;
    /// the next one gives up on a reader that stopped reading.
    async fn show(&self, sink: Sink, answered: bool) -> super::CliResult<()> {
        tokio::select! {
            biased;
            () = self.stop.clone(), if !answered => Err(interrupted()),
            Ok(()) = tokio::signal::ctrl_c(), if answered => Err(interrupted()),
            result = self.deadline(show(sink)) => result,
        }
    }
}

/// Run a command's work under its limits. Ctrl-C is caught before any of it.
async fn bounded<T>(
    context: &commonware_runtime::tokio::Context,
    timeout: Option<Duration>,
    work: impl AsyncFnOnce(Limits<'_>) -> super::CliResult<T>,
) -> super::CliResult<T> {
    let mut stop = hellas_sdk::node::stop_on(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    // The first poll installs the handler.
    let _ = futures::poll!(&mut stop);
    let limits = Limits {
        context,
        deadline: timeout.map(|timeout| context.current() + timeout),
        stop,
    };
    Box::pin(work(limits)).await.map_err(|error| {
        match (timeout, error.downcast_ref::<ExecutionError>()) {
            (_, Some(e)) if e.unsupported_method() => {
                error.context(hellas_gateway::WorkGatewayError::IncompatiblePeer)
            }
            (Some(_), Some(ExecutionError::Stopped(RequestStopped::Deadline))) => anyhow::anyhow!(
                "exceeded --timeout; rerun with the same job folder to recover its attempt"
            ),
            _ => error,
        }
    })
}

/// The last quote this command printed, so an unchanged one prints once.
type ShownQuote = Arc<Mutex<Option<(hellas_kernel::TermsHash, u64, u64)>>>;

/// Shared model selection, placement and payment flags for rendered jobs.
#[derive(Debug, Args)]
struct ModelArgs {
    #[command(flatten)]
    client: ClientArgs,
    /// Local model path, Hub reference, or content-addressed model.
    #[arg(long, value_name = "MODEL")]
    model: PathBuf,
    /// Pay the provider its quoted price per job, at most MAX.
    #[arg(long, value_name = "MAX", requires = "provider", conflicts_with = "access", value_parser = clap::value_parser!(u64).range(1..))]
    pay: Option<u64>,
    #[command(flatten)]
    target: TargetArgs,
}
impl ModelArgs {
    /// Reading stdin and opening the model spend the same timeout as execution.
    async fn prepare<T>(
        &mut self,
        context: &Context,
        work: impl AsyncFnOnce(&mut Self) -> super::CliResult<T>,
    ) -> super::CliResult<T> {
        let (runtime, timeout) = (&context.context, self.client.timeout);
        let started = runtime.current();
        let result = bounded(runtime, timeout, async |limits| {
            limits.step(work(self)).await
        })
        .await?;
        let spent = runtime
            .current()
            .duration_since(started)
            .unwrap_or_default();
        self.client.timeout = timeout.map(|timeout| timeout.saturating_sub(spent));
        Ok(result)
    }

    /// One command can claim stdin once. A detached reader may wait for EOF,
    /// but cannot keep the runtime alive after a timeout or interrupt.
    async fn read_stdin<T: Send + 'static>(
        &mut self,
        context: &Context,
        read: impl FnOnce() -> super::CliResult<T> + Send + 'static,
    ) -> super::CliResult<T> {
        self.prepare(context, async move |_| {
            let (sender, input) = tokio::sync::oneshot::channel();
            std::thread::Builder::new().spawn(move || {
                let _ = sender.send(read());
            })?;
            input.await.context("stdin reader stopped")?
        })
        .await
    }

    async fn open(
        &mut self,
        context: &Context,
        companions: Option<&crate::hub::Companions>,
    ) -> super::CliResult<Arc<ModelPackage>> {
        self.prepare(context, async |model| model.load(context, companions).await)
            .await
    }

    async fn load(
        &mut self,
        context: &Context,
        companions: Option<&crate::hub::Companions>,
    ) -> super::CliResult<Arc<ModelPackage>> {
        use hellas_client::model::{ModelPackage, ModelUnavailable};
        let spec = companions.map_or_else(|| self.model.clone().into(), |c| c.spec(&self.model));
        let mut pinned = crate::hub::Revisions::default().pin_spec(&spec).await?;
        let evaluator = self.target.renderer()?;
        let mut private = None;
        use hellas_store::content::Locator;
        if let Some(Locator::Hellas { id, mut seeds }) =
            hellas_client::model::model_locator(&pinned.model)?
        {
            let mut provider = None;
            if let Some(file) = &self.target.access {
                let spec = self.target.access_spec(
                    file.clone(),
                    &self.client,
                    self.client.assurance.unwrap_or_default(),
                )?;
                let Target::Grant(grant) =
                    context.node().resolve(spec).await.map_err(node_error)?
                else {
                    unreachable!("access selects a grant")
                };
                let offer = grant.offer();
                let node = hellas_sdk::client::ProviderAddress::of(&offer.provider)?.node;
                provider = Some((node, offer.addresses.clone()));
                if seeds.is_empty() || seeds.iter().any(|seed| seed.id == node) {
                    private = Some((id, node, grant));
                }
            } else if let Some(remote) = &self.client.provider {
                provider = Some((
                    remote.address.node,
                    remote.addresses.iter().map(ToString::to_string).collect(),
                ));
            }
            if seeds.is_empty()
                && let Some((node, ips)) = provider
            {
                for ip in ips
                    .iter()
                    .filter_map(|ip| ip.parse().ok())
                    .chain(self.client.addresses.iter().copied())
                {
                    seeds.push(iroh::EndpointAddr::new(node).with_ip_addr(ip));
                }
                if seeds.is_empty() {
                    seeds.push(iroh::EndpointAddr::new(node));
                }
                pinned.model = Locator::Hellas { id, seeds }.to_string().into();
            }
        }
        let content = self.target.content(context, Some(&pinned)).await?;
        let package = match (pinned.open(&evaluator, content.as_ref()).await, private) {
            (Err(error), Some((id, node, grant))) if error.is::<ModelUnavailable>() => {
                let store = grant.model_content(node).await?;
                ModelPackage::open_peer(id, store, &evaluator).await?
            }
            (result, _) => result?,
        };
        Ok(Arc::new(package))
    }

    async fn run(
        self,
        context: &Context,
        package: &ModelPackage,
        request: ModelRequest<'_>,
        evidence: impl FnOnce(&Path) -> Option<PathBuf>,
        show: impl FnOnce(ModelResponse) -> super::CliResult<Sink> + Send,
    ) -> super::CliResult<()> {
        let evaluator = self.target.renderer()?;
        run_quoted(
            &self.client,
            self.target,
            context,
            self.pay,
            None,
            Asked::Program(evaluator),
            model_job(package, request),
            true,
            evidence,
            |_, completed, _| show(package.decode(&completed.output)?),
        )
        .await
    }
}

/// Renders a model request for each evaluator asked of it.
fn model_job(package: &ModelPackage, request: ModelRequest<'_>) -> impl BuildJob {
    async move |_: Option<&InvocationPolicy>, price: u64, evaluator: Option<&str>| {
        let evaluator = evaluator.context("a model job names its renderer")?;
        let job = package.render_for(evaluator, &request).await?;
        let (environment, plan) = (job.environment, job.plan);
        Ok(Job::compute(
            price,
            evaluator.into(),
            environment,
            plan,
            job.inputs,
            job.content,
        )
        .await?)
    }
}

impl TargetArgs {
    fn access_spec(
        &self,
        file: PathBuf,
        client: &ClientArgs,
        assurance: Assurance,
    ) -> super::CliResult<TargetSpec> {
        if let Some(provider) = &client.provider {
            ensure!(
                provider.addresses.is_empty(),
                "grant addresses come from the signed offer"
            );
        }
        Ok(TargetSpec::Access {
            file,
            provider: client.provider.as_ref().map(|p| p.address),
            assurance,
            apple_policy: client.apple_policy()?,
            resource: self.resource,
        })
    }

    async fn content(
        &self,
        context: &Context,
        model: Option<&hellas_client::model::ModelSpec>,
    ) -> super::CliResult<Option<hellas_store::content::DiskStore>> {
        #[cfg(feature = "compute")]
        if self.local {
            let store = context
                .local_content()
                .get_or_try_init(|| async {
                    let files = match model {
                        Some(model) => model.files().await?,
                        None => Default::default(),
                    };
                    crate::compute::content(&context.home, &self.native, &files.local, &files.hub)
                        .await
                })
                .await?;
            if let Some(model) = model
                && let Some(hellas_store::content::Locator::Hellas { id, seeds }) =
                    hellas_client::model::model_locator(&model.model)?
            {
                use hellas_store::content::{ContentStore as _, Locator, Scope};
                let acquired = store
                    .acquire(
                        &Scope::Owner,
                        Locator::Hellas { id, seeds },
                        None,
                        Default::default(),
                    )
                    .await?;
                store.activate_model(acquired.object).await?;
            }
            return Ok(Some(store.clone()));
        }
        #[cfg(not(feature = "compute"))]
        let _ = (context, model);
        Ok(None)
    }

    /// The evaluator a rendered job names: the local GPU's, or the one remote
    /// work must select.
    fn renderer(&self) -> super::CliResult<String> {
        #[cfg(feature = "compute")]
        if self.local {
            return Ok(self.native.gpu.config()?.gpu.evaluator());
        }
        self.backend
            .clone()
            .context("remote jobs name their renderer with --backend EVALUATOR")
    }

    /// `pay` is the most a paid job may cost; free targets take 0.
    async fn resolve(
        &self,
        client: &ClientArgs,
        context: &Context,
        pay: u64,
        assurance: Assurance,
        shown: &ShownQuote,
    ) -> super::CliResult<Target> {
        #[cfg(feature = "compute")]
        if self.local {
            ensure!(pay == 0, "local work is not paid; drop --pay");
            let content = self
                .content(context, None)
                .await?
                .context("local content is not prepared")?;
            let spec = TargetSpec::Local {
                content,
                gpu: self.native.gpu.config()?,
                timeout: client.timeout.unwrap_or(Duration::from_secs(86_400)),
            };
            return context.node().resolve(spec).await.map_err(node_error);
        }
        let spec = match self.access {
            Some(ref file) => self.access_spec(file.clone(), client, assurance)?,
            None => {
                let shown = shown.clone();
                let funding = SessionFundingOptions {
                    on_quote: Some(Arc::new(move |quote| {
                        if let Some(text) = new_quote(&shown, quote) {
                            note(text);
                        }
                    })),
                    ..Default::default()
                };
                TargetSpec::Paid(Box::new(
                    client
                        .paid_spec(pay, assurance, context.chain.clone())?
                        .with_validators(client.validators.clone())
                        .with_funding(funding),
                ))
            }
        };
        context.node().resolve(spec).await.map_err(node_error)
    }
}

/// The execution error itself, which `bounded` explains.
fn node_error(error: hellas_sdk::node::Error) -> anyhow::Error {
    match error {
        hellas_sdk::node::Error::Execution(error) => (*error).into(),
        error => error.into(),
    }
}

/// The text of `quote`, unless it is the one last shown.
fn new_quote(shown: &ShownQuote, quote: &PaidQuote) -> Option<String> {
    let key = (
        quote.terms.hash(),
        quote.policy.fixed_price,
        quote.funding_value,
    );
    (shown.lock().unwrap().replace(key) != Some(key)).then(|| describe_quote(quote))
}

fn describe_quote(quote: &PaidQuote) -> String {
    let price = quote.policy.fixed_price;
    let deadlines = quote.deadline_offsets;
    let terms = &quote.terms;
    let timing = terms.timing;
    let wait = timing.response.max(timing.evidence);
    let window = |blocks: u64| match quote.observed_block_ms {
        Some(ms) => {
            let elapsed = u128::from(blocks) * u128::from(ms);
            if elapsed < 1000 {
                format!("{blocks} blocks (about {elapsed} ms)")
            } else {
                format!("{blocks} blocks (about {} s)", elapsed / 1000)
            }
        }
        None => format!("{blocks} blocks"),
    };
    let funding = match quote.retained_setup() {
        Some(_) => "already funded".to_owned(),
        None => format!("{} funding", quote.funding_value),
    };
    let mut lines = vec![format!(
        "Paid quote: {price} per job, {funding}. Fee payer {:?}.",
        terms.fee_payer
    )];
    lines.push(format!(
        "Job deadlines from proposal (blocks): acceptance +{}, dispatch +{}, delivery +{}, payment +{}.",
        deadlines.acceptance.get(),
        deadlines.dispatch.get(),
        deadlines.terminal.get(),
        deadlines.payment.get()
    ));
    lines.push(format!(
        "Horizon at height {}. Response {}, filing {}, evidence {}. Maximum unilateral wait after a start {}.",
        terms.horizon.get(),
        window(timing.response),
        window(timing.filing),
        window(timing.evidence),
        window(wait)
    ));
    lines.push(match quote.observed_block_ms {
        Some(ms) => {
            format!("Estimates use {ms} ms per observed block. A chain halt freezes the windows.")
        }
        None => "Block-rate estimate unavailable. A chain halt freezes the windows.".into(),
    });
    for side in hellas_kernel::Side::ALL {
        let t = side.get(&terms.side);
        let p = t.penalty;
        let route = t.route;
        let remainder = route.remainder.map_or_else(
            || "none".into(),
            |d| {
                let owner = hellas_chain::domain::SettlementKey::from(d.owner);
                let mut output = owner.to_string();
                if d.owner == terms.parties.get(side).owner() {
                    output.push_str(" (returns to this side’s owner)");
                }
                match d.delegation {
                    hellas_kernel::CoinDelegation::None => {}
                    hellas_kernel::CoinDelegation::Plain(key) => output.push_str(&format!(
                        " with plain delegation to {}",
                        hellas_chain::domain::SettlementKey::from(key)
                    )),
                    hellas_kernel::CoinDelegation::Scoped(key, _) => output.push_str(&format!(
                        " with scoped delegation to {} (canonical destination {})",
                        hellas_chain::domain::SettlementKey::from(key),
                        hex::encode(hellas_channel::model::work::encode_kernel(&d))
                    )),
                }
                output
            },
        );
        let shortfall = t.shortfall();
        let coverage = if t.covered() {
            "covered".to_owned()
        } else {
            format!(
                "uncovered (deposit shortfall {}, violation penalty shortfall {})",
                shortfall.deposit, shortfall.violation
            )
        };
        lines.push(format!(
            "Side {side:?}: cap {}, deposit {}, job price max {}. Penalties: understate {}, violation {}, missed turn {}. First {} of forfeitures goes to the other side, remainder to {remainder}. Deposit {coverage}.",
            t.cap, t.deposit, t.job_price_max, p.understate, p.violation, p.miss, route.award
        ));
    }
    lines.join("\n")
}

/// Builds a command's job for one seller's policy, price and evaluator. It keeps
/// the command's inputs, so it can build again for another seller.
trait BuildJob:
    AsyncFnMut(Option<&InvocationPolicy>, u64, Option<&str>) -> super::CliResult<Job>
{
}
impl<T> BuildJob for T where
    T: AsyncFnMut(Option<&InvocationPolicy>, u64, Option<&str>) -> super::CliResult<Job>
{
}

/// What a helper command asks for, whatever its seller's price and policy.
enum Asked {
    /// A Compute job for this evaluator, identified by building it unpriced.
    Program(String),
    Fetch {
        digest: Digest,
        contract: hellas_rpc::FetchContract,
        request: Box<hellas_fetch::http::HttpFetchRequest>,
        product: FetchProduct,
        /// The caller named no response cap, so the seller's applies.
        default_cap: bool,
    },
}
impl Asked {
    /// Whether `saved` answers this request, whose digest is `asked`. A resource
    /// may rewrite the headers and body it was given, but nothing else. The
    /// digest beside the saved job covers what was given.
    fn became(&self, asked: Digest, saved: &Job) -> super::CliResult<bool> {
        Ok(match (self, saved.input()) {
            (Self::Program(_), input) => Job::from_input(0, input.clone())?.digest() == asked,
            (
                Self::Fetch {
                    contract,
                    request,
                    product,
                    default_cap,
                    ..
                },
                JobInput::Fetch {
                    target,
                    contract: sold,
                    request: sent,
                    ..
                },
            ) => {
                let mut sent = hellas_fetch::http::HttpFetchRequest::decode(sent)?;
                if *default_cap {
                    sent.max_response_bytes = request.max_response_bytes;
                }
                let sold_product = match target {
                    FetchTarget::Generic => FetchProduct::Generic,
                    FetchTarget::Resource { resource, .. } => {
                        sent.headers.clone_from(&request.headers);
                        sent.body_base64.clone_from(&request.body_base64);
                        FetchProduct::Resource(*resource)
                    }
                };
                contract == sold
                    && **request == sent
                    && (*product == FetchProduct::Any || *product == sold_product)
            }
            _ => false,
        })
    }
}

/// Where this client keeps the jobs it saved.
fn jobs(chain: &hellas_chain::chain_dir::ChainDir) -> PathBuf {
    chain.client().join("jobs")
}

/// The file naming the job `asked` last became at `target`. Local work keeps
/// no record.
fn request_file(
    chain: &hellas_chain::chain_dir::ChainDir,
    target: &Target,
    attempt: Option<&Path>,
    asked: Digest,
) -> super::CliResult<Option<PathBuf>> {
    let scope = match target {
        Target::Paid(paid) => paid.provider().to_string(),
        Target::Grant(grant) => {
            let attempt = attempt.map(std::path::absolute).transpose()?;
            let resource = grant.policy().resource;
            format!(
                "{}/{resource}/{attempt:?}",
                hex::encode(grant.offer().grant.id.0)
            )
        }
        Target::Local(_) => return Ok(None),
    };
    let request = hash_tuple(
        "hellas.job.request.v1",
        &[scope.as_bytes(), asked.as_bytes()],
    );
    Ok(Some(jobs(chain).join("requests").join(request.to_string())))
}

/// Take this request until its job is selected, waiting for any other helper.
async fn own_request(
    chain: &hellas_chain::chain_dir::ChainDir,
    request: &Path,
) -> super::CliResult<Ownership> {
    chain.persist_if_missing()?;
    let folder = request.parent().context("a request file has a folder")?;
    chain.client().durability().create_dir_all(folder)?;
    Ok(hellas_sdk::node::exclusive(request).await?)
}

/// The saved job `request` names, while its attempt at `target` still stands.
/// Neither a new quote nor a new render may replace it.
async fn prior(
    context: &Context,
    target: &Target,
    attempt: Option<&Path>,
    (request, digest): &(PathBuf, Digest),
    asked: &Asked,
) -> super::CliResult<Option<(Job, PathBuf)>> {
    if !request.try_exists()? || attempt.is_some_and(|file| !file.exists()) {
        return Ok(None);
    }
    let folder = super::read_bounded_regular_file(request, "saved request", 256)?;
    let bound = String::from_utf8(folder)?;
    let (folder, answers) = bound
        .split_once(' ')
        .context("the saved request is damaged")?;
    let directory = jobs(&context.chain).join(folder);
    let job = Job::load(&directory).await.with_context(|| {
        format!(
            "this request already ran as the saved job {}, which cannot be read",
            directory.display()
        )
    })?;
    ensure!(
        job.folder_digest().to_string() == folder,
        "the saved job {} has changed",
        directory.display()
    );
    ensure!(
        answers == digest.to_string() && asked.became(*digest, &job)?,
        "the saved job {} does not match this request",
        directory.display()
    );
    // An unreadable or ambiguous history is left for the selection to refuse.
    if let Target::Paid(paid) = target
        && let Ok(found) = context.node().find_paid(&job).await
        && found.is_none_or(|(_, provider)| provider != paid.provider())
    {
        return Ok(None);
    }
    Ok(Some((job, directory)))
}

/// Helper commands continue the job this request last became. Otherwise they
/// quote: resolve the target, take its price (a paid provider's quote, at most
/// `pay`), build the job for its policy, price and evaluator, save it (in
/// `save`, or under the client state by digest) and run it once. `evidence`
/// names where the signed evidence goes, given the job folder.
#[allow(clippy::too_many_arguments)]
async fn run_quoted(
    client: &ClientArgs,
    target: TargetArgs,
    context: &Context,
    pay: Option<u64>,
    save: Option<PathBuf>,
    asked: Asked,
    mut build: impl BuildJob,
    needs_stdout: bool,
    evidence: impl FnOnce(&Path) -> Option<PathBuf>,
    present: impl FnOnce(&Job, &Completed, &str) -> super::CliResult<Sink> + Send,
) -> super::CliResult<()> {
    let (shown, attempt) = (ShownQuote::default(), target.attempt.as_deref());
    let (pay, assurance) = (pay.unwrap_or(0), client.assurance.unwrap_or_default());
    bounded(&context.context, client.timeout, async |limits| {
        // Whoever owns the request quotes, publishes and selects its job before
        // another helper looks for it.
        let (request, owned, resolved, held) = limits
            .step(async {
                let resolve = target.resolve(client, context, pay, assurance, &shown);
                let resolved = resolve.await?;
                let digest = match &asked {
                    Asked::Program(evaluator) => build(None, 0, Some(evaluator)).await?.digest(),
                    Asked::Fetch { digest, .. } => *digest,
                };
                let request = request_file(&context.chain, &resolved, attempt, digest)?
                    .map(|file| (file, digest));
                let owned = match &request {
                    Some((request, _)) => {
                        Some((own_request(&context.chain, request).await?, needs_stdout))
                    }
                    None => None,
                };
                let held = match &request {
                    Some(request) if !client.buy_again => {
                        prior(context, &resolved, attempt, request, &asked).await?
                    }
                    _ => None,
                };
                Ok((request, owned, resolved, held))
            })
            .await?;
        if let Some((job, directory)) = held {
            ensure!(
                job.price() <= pay || matches!(resolved, Target::Grant(_)),
                "this request already ran as the saved job {} at {}, above --pay {pay}",
                directory.display(),
                job.price()
            );
            let directory = match save {
                Some(save) => limits
                    .step(async { Ok(job.save(&save).await?) })
                    .await
                    .map(|()| save)?,
                None => directory,
            };
            note(format!("job: {}", directory.display()));
            let evidence = evidence(&directory);
            let present =
                |completed: &Completed, provider: &str| present(&job, completed, provider);
            return run_saved(
                client,
                &target,
                context,
                &job,
                &limits,
                evidence.as_deref(),
                owned,
                present,
            )
            .await;
        }
        let mut resolved = resolved;
        let (job, directory) = limits
            .step(async {
                let quote = resolved.quote(limits.deadline).await.map_err(node_error)?;
                if let Some(text) = quote.as_ref().and_then(|quote| new_quote(&shown, quote)) {
                    note(text);
                }
                let (policy, evaluator) = match &asked {
                    // The evaluator alone fixes a rendered job.
                    Asked::Program(evaluator) => (resolved.policy().cloned(), Some(&**evaluator)),
                    Asked::Fetch { .. } => {
                        (resolved.render_policy().await.map_err(node_error)?, None)
                    }
                };
                let price = quote.map_or(0, |quote| quote.policy.fixed_price);
                let job = build(policy.as_ref(), price, evaluator).await?;
                client
                    .save_job(&context.chain, job, save, request.as_ref())
                    .await
            })
            .await?;
        execute(
            client,
            context,
            resolved,
            attempt,
            &job,
            &limits,
            evidence(&directory).as_deref(),
            owned,
            |completed, provider| present(&job, completed, provider),
        )
        .await
    })
    .await
}

/// A saved job folder keeps its exact signed price: resolve its target, run
/// it once, keep the signed evidence in `evidence`, then present it.
#[allow(clippy::too_many_arguments)]
async fn run_saved(
    client: &ClientArgs,
    target: &TargetArgs,
    context: &Context,
    job: &Job,
    limits: &Limits<'_>,
    evidence: Option<&Path>,
    owned: Option<(Ownership, bool)>,
    present: impl FnOnce(&Completed, &str) -> super::CliResult<Sink> + Send,
) -> super::CliResult<()> {
    let job = &job.clone().with_added_pins(
        client.require_apple_app_id.as_deref(),
        client.require_apple_cdhash.as_deref(),
    )?;
    let mut effective = client.clone();
    effective.require_apple_app_id = job.require_apple_app_id.clone();
    effective.require_apple_cdhash = job.require_apple_cdhash.clone();
    let assurance = effective.assurance.unwrap_or_default().max(job.assurance());
    let shown = ShownQuote::default();
    let resolve = target.resolve(&effective, context, job.price(), assurance, &shown);
    let resolved = limits.step(resolve).await?;
    let attempt = target.attempt.as_deref();
    execute(
        &effective, context, resolved, attempt, job, limits, evidence, owned, present,
    )
    .await
}

/// Continue this job's operation at `target`, or start one, and hand its result
/// over. Only a result that was saved and presented in time is reported
/// delivered. `owned` keeps other helpers off the request until its job is
/// selected.
#[allow(clippy::too_many_arguments)]
async fn execute(
    client: &ClientArgs,
    context: &Context,
    target: Target,
    attempt: Option<&Path>,
    job: &Job,
    limits: &Limits<'_>,
    evidence: Option<&Path>,
    owned: Option<(Ownership, bool)>,
    present: impl FnOnce(&Completed, &str) -> super::CliResult<Sink> + Send,
) -> super::CliResult<()> {
    let mut sources = std::collections::BTreeMap::<_, Vec<_>>::new();
    for hint in &client.source_hints {
        sources
            .entry(hint.id)
            .or_default()
            .push(hint.source.clone());
    }
    let submitted = job
        .clone()
        .with_source_hints(hellas_store::content::SourceHints::new(sources)?);
    let node = context.node();
    let provider = target.provider_label(&context.producer);
    let submit = async {
        let id = match &target {
            Target::Paid(paid) => {
                let intent = match client.buy_again {
                    true => PurchaseIntent::BuyAgain,
                    false => PurchaseIntent::ContinueOrStart,
                };
                node.select_paid(paid, &submitted, intent).await
            }
            Target::Grant(grant) => node.select_grant(grant, &submitted, attempt).await,
            Target::Local(_) => OperationId::generate(),
        };
        let id = id.map_err(node_error)?;
        #[cfg(unix)]
        let needs_stdout = matches!(owned, Some((_, true)));
        drop(owned);
        // A helper should not start work with a full result pipe, including
        // merged output. Wait under the command limits after releasing its lock.
        #[cfg(unix)]
        if needs_stdout {
            let mut output = libc::pollfd {
                fd: libc::STDOUT_FILENO,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: poll borrows this single descriptor with a zero timeout.
            while unsafe { libc::poll(&mut output, 1, 0) } == 0 {
                context.context.sleep(Duration::from_millis(20)).await;
            }
        }
        let options = RunOptions {
            deadline: limits.deadline,
            stop: Some(limits.stop.clone()),
            ..Default::default()
        };
        node.submit_with(id, target, submitted, options)
            .await
            .map_err(node_error)
    };
    let mut operation = limits.step(submit).await?;
    // The operation answers Ctrl-C itself: it stops the work or collects it.
    let result = async { operation.result().await.map_err(node_error) };
    let completed = limits.deadline(result).await?;
    let answered = futures::poll!(limits.stop.clone()).is_ready();
    if let Some(directory) = evidence {
        save_outputs(directory, job, &completed, &provider)?;
        limits.check()?;
    }
    let cut = is_cut(job, &completed);
    if let Outcome::Failed(reason) = &completed.output.outcome
        && !cut
    {
        bail!("work {} failed: {reason:?}", completed.work_id);
    }
    let sink = present(&completed, &provider)?;
    limits.show(sink, answered).await?;
    let report = async { operation.report_delivered().await.map_err(node_error) };
    limits.deadline(report).await?;
    if client.settle {
        let settle = async {
            let channel = node.channel(operation.id()).await.map_err(node_error)?;
            let receipt = node
                .settle(client.reach(channel)?)
                .await
                .map_err(node_error)?;
            note(format!(
                "settled channel {}: provider payout {}",
                receipt.channel, receipt.provider_payout
            ));
            Ok(())
        };
        limits.step(settle).await?;
    }
    // The caller's cap cut a response it still pays for: the prefix is
    // delivered above, and the exit status says it is incomplete.
    if cut {
        bail!(
            "work {}: the response was cut by the response cap you signed; its delivered prefix is the output",
            completed.work_id
        );
    }
    Ok(())
}

pub async fn run(args: TransactArgs, context: &Context) -> super::CliResult<()> {
    // Load every input before network activity or an owner approval.
    let Some(job) = args.job.as_deref() else {
        return bounded(&context.context, args.client.timeout, async |limits| {
            limits.step(client::settle(&args.client, context)).await
        })
        .await;
    };
    let job = Job::load(job).await?;
    let output = args.output.as_deref();
    #[cfg(feature = "compute")]
    if args.target.local {
        job.check_local_requirements()?;
    }
    let present =
        |completed: &Completed, provider: &str| present_job(&job, completed, provider, output);
    bounded(&context.context, args.client.timeout, async |limits| {
        run_saved(
            &args.client,
            &args.target,
            context,
            &job,
            &limits,
            output,
            None,
            present,
        )
        .await
    })
    .await
}

/// A job command's result: the output unless saved to a folder, then what
/// was bought from whom.
fn present_job(
    job: &Job,
    completed: &Completed,
    provider: &str,
    output: Option<&Path>,
) -> super::CliResult<Sink> {
    let mut text = String::new();
    if output.is_none() {
        if is_https(job) {
            use base64::{Engine as _, engine::general_purpose::STANDARD};
            let body = STANDARD.encode(http_body(job, completed)?);
            text = format!("output-0000 (base64): {body}\n");
        } else {
            text = format!("output: {}\n", serde_json::to_string(&completed.output)?);
        }
    }
    text.push_str(&wording(provider, job, completed));
    Ok(line(text))
}

pub async fn fetch(args: FetchArgs, context: &Context) -> super::CliResult<()> {
    let request = args.request()?;
    let contract = args.contract()?;
    let default_cap = args.max_response_bytes.is_none();
    let assurance = args.client.assurance.unwrap_or_default();
    let (resource, generic) = (args.product.fetch_resource, args.product.generic);
    let terms = (
        &request,
        default_cap,
        resource,
        generic,
        assurance.to_byte(),
    );
    let terms = serde_json::to_vec(&terms)?;
    let digest = hash_tuple(
        "hellas.fetch.request.v1",
        &[&contract.canonical_bytes(), &terms],
    );
    run_quoted(
        &args.client,
        args.target,
        context,
        args.pay,
        args.save_job,
        Asked::Fetch {
            digest,
            contract: contract.clone(),
            request: request.clone().into(),
            product: args.product.product(),
            default_cap,
        },
        fetch_job(contract, request, &args.product, default_cap, assurance),
        args.output.is_none(),
        |_| None,
        |job, completed, provider| {
            let (body, wording) = (
                http_body(job, completed)?,
                wording(provider, job, completed),
            );
            let path = args.output.clone();
            Ok(Box::new(move || {
                match path {
                    Some(path) => write(&path, &body)?,
                    None => {
                        let mut output = std::io::stdout().lock();
                        output.write_all(&body)?;
                        output.flush()?;
                    }
                }
                note(wording);
                Ok(())
            }))
        },
    )
    .await
}

/// Builds the Fetch job each seller's policy admits.
fn fetch_job(
    contract: hellas_rpc::FetchContract,
    request: hellas_fetch::http::HttpFetchRequest,
    product: &FetchProductArgs,
    default_cap: bool,
    assurance: Assurance,
) -> impl BuildJob {
    use hellas_client::fetch::{FetchSelectError, ResponseCap};
    let product = product.product();
    let cap = if default_cap {
        ResponseCap::Product
    } else {
        ResponseCap::Given
    };
    async move |policy: Option<&InvocationPolicy>, price: u64, _: Option<&str>| {
        let policy = policy
            .context("local execution runs Compute jobs; Fetch needs --provider or --access")?;
        hellas_client::fetch::fetch_job(
            policy,
            &contract,
            request.clone(),
            product,
            cap,
            price,
            assurance,
        )
        .map_err(|error| match error {
            FetchSelectError::Ambiguous(choices) => anyhow::anyhow!(
                "several Fetch products match this request; choose {}",
                choices
                    .iter()
                    .map(|choice| match choice {
                        FetchProduct::Resource(resource) => format!("--fetch-resource {resource}"),
                        _ => "--generic".to_owned(),
                    })
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
            error => error.into(),
        })
    }
}
impl FetchArgs {
    /// The named HTTPS contract; checked before any provider is contacted.
    fn contract(&self) -> super::CliResult<hellas_rpc::FetchContract> {
        Ok(match self.contract.as_str() {
            "http" => hellas_rpc::FetchContract::http()?,
            path => serde_json::from_slice(&super::read_bounded_regular_file(
                Path::new(path),
                "contract",
                hellas_rpc::protocol::fetch_contract::MAX_FETCH_CONTRACT_BYTES,
            )?)?,
        })
    }

    fn request(&self) -> super::CliResult<hellas_fetch::http::HttpFetchRequest> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use hellas_fetch::http::*;
        use hellas_fetch::{HttpTls, HttpTrustRoots};
        let headers = self
            .headers
            .iter()
            .map(|header| {
                let (key, value) = header
                    .split_once(':')
                    .context("--header must be 'Name: value'")?;
                Ok((key.trim().to_ascii_lowercase(), value.trim().to_owned()))
            })
            .collect::<super::CliResult<_>>()?;
        let body = match &self.data {
            Some(value) => super::read_bounded_regular_file(
                Path::new(value.strip_prefix('@').context("--data must name @FILE")?),
                "request body",
                hellas_fetch::http::MAX_HTTP_REQUEST_BODY_BYTES,
            )?,
            None => Vec::new(),
        };
        let roots = if self.tls_roots.is_empty() {
            HttpTrustRoots::WebPki
        } else {
            HttpTrustRoots::Certificates {
                der_base64: self
                    .tls_roots
                    .iter()
                    .map(|path| {
                        Ok(STANDARD.encode(super::read_bounded_regular_file(
                            path,
                            "TLS root",
                            24 * 1024,
                        )?))
                    })
                    .collect::<super::CliResult<_>>()?,
            }
        };
        let mut request = HttpFetchRequest {
            url: self.url.clone(),
            method: self.method.clone(),
            headers,
            body_base64: STANDARD.encode(body),
            tls: None,
            max_response_bytes: self
                .max_response_bytes
                .unwrap_or(hellas_fetch::http::MAX_HTTP_RESPONSE_BYTES),
        };
        if request.parsed_url()?.scheme() == "https"
            || !self.tls_roots.is_empty()
            || !self.spki_sha256.is_empty()
        {
            request.tls = Some(HttpTls {
                roots,
                spki_sha256: self.spki_sha256.clone(),
            });
        }
        request.validate()?;
        Ok(request)
    }
}

fn is_https(job: &Job) -> bool {
    matches!(job.input(), JobInput::Fetch { .. })
}

/// A Fetch response the caller's signed cap cut off after its head.
fn is_cut(job: &Job, completed: &Completed) -> bool {
    is_https(job) && completed.output.outcome == Outcome::Failed(FailureReason::CallerLimit)
}

fn http_body(job: &Job, completed: &Completed) -> super::CliResult<Vec<u8>> {
    let JobInput::Fetch { request, .. } = job.input() else {
        bail!("not an HTTPS Fetch job");
    };
    if is_cut(job, completed) {
        let mut body = Vec::new();
        for event in hellas_rpc::protocol::invocation::fetch::http_events(&completed.output)? {
            if let hellas_fetch::http::HttpResponseEvent::Body { base64 } = event? {
                body.extend(hellas_fetch::http::decode_base64(&base64)?);
            }
        }
        return Ok(body);
    }
    let request = hellas_fetch::http::HttpFetchRequest::decode(request)?;
    let output = hellas_rpc::protocol::invocation::fetch::decode_output(
        &completed.output,
        &completed.provider_key,
    )?;
    Ok(hellas_rpc::http_fetch::HttpFetchResponse::from_output(&request, &output)?.body)
}

/// The signed evidence of one completion, whoever funded it.
fn save_outputs(
    directory: &Path,
    job: &Job,
    completed: &Completed,
    provider: &str,
) -> super::CliResult<()> {
    hellas_private::create_dir_all_durable(directory)?;
    write(&directory.join("transcript.cbor"), &completed.transcript)?;
    let mut result = serde_json::json!({
        "job": job.digest().to_string(),
        "work": completed.work_id.to_string(),
        "provider": provider,
        "outcome": completed.output.outcome,
    });
    if let Some(paid) = completed.paid {
        result["channel"] = paid.channel_id.to_string().into();
        result["paid"] = paid.price.into();
    }
    write(
        &directory.join("result.json"),
        &serde_json::to_vec_pretty(&result)?,
    )?;
    if is_https(job) {
        write(&directory.join("output-0000"), &http_body(job, completed)?)?;
    } else {
        for (index, artifact) in completed.output.artifacts.iter().enumerate() {
            write(
                &directory.join(format!("output-{index:04}")),
                artifact.bytes.as_bytes(),
            )?;
        }
        write(
            &directory.join("output.json"),
            &serde_json::to_vec_pretty(&completed.output)?,
        )?;
    }
    Ok(())
}

fn write(path: &Path, bytes: &[u8]) -> super::CliResult<()> {
    hellas_private::write_atomically(path, ".writing", bytes)?;
    Ok(())
}

fn wording(provider: &str, job: &Job, completed: &Completed) -> String {
    let funding = match completed.paid {
        Some(paid) => format!(
            "paid {} · work {} · channel {} (`hellas transact --settle --provider {provider}` settles this provider's channels)",
            paid.price, completed.work_id, paid.channel_id,
        ),
        None => format!("granted · work {}", completed.work_id),
    };
    format!(
        "signed by provider {provider} and matches this job {} (evaluator {}, adaptor {})\nHellas did not re-run this job. The signature shows who answered, not that the answer is right.\n{funding}",
        job.digest(),
        job.manifest().application().evaluator(),
        job.manifest().application().adaptor(),
    )
}

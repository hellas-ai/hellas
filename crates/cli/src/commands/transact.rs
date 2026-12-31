//! Job folders and helpers share the SDK transaction and its home database.
use crate::stdio::{Sink, line, note, show};
use anyhow::{Context as _, bail, ensure};
use clap::Args;
use commonware_runtime::{Clock as _, Supervisor as _};
use hellas_attestation::{AppleAppId, AppleCdHash, ApplePolicy, AttestationError};
use hellas_auth::authority::ResourceId;
use hellas_client::model::{ComputeJob, ModelPackage, ModelResponse};
use hellas_rpc::Assurance;
use hellas_rpc::protocol::invocation::output::{FailureReason, InvocationOutput, Outcome};
use hellas_sdk::BackendState;
use hellas_sdk::daemon_config::PaidAcceptance;
use hellas_sdk::{
    Backend,
    execution::{Completed, Delivery, ExecutionError, Executor, RequestStopped},
    job::{Job, JobInput},
    paid_client::{PaidQuote, PaidWorkOptions},
};
use std::{
    io::Write as _,
    net::SocketAddr,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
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
    /// Durable attempt record (default: under the client state, by offer and job).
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
    #[arg(long, value_name = "DIR")]
    save_job: Option<PathBuf>,
    #[command(flatten)]
    target: TargetArgs,
}

use hellas_sdk::home::{Home as Context, TargetSpec};

impl ClientArgs {
    fn apply_requirements(&self, job: Job) -> super::CliResult<Job> {
        Ok(job.with_requirements(
            self.assurance.unwrap_or_default(),
            self.require_apple_app_id.clone(),
            self.require_apple_cdhash.clone(),
        )?)
    }

    fn paid_provider(&self) -> super::CliResult<&Provider> {
        self.provider
            .as_ref()
            .context("paid execution requires --provider")
    }

    fn options_with_config(
        &self,
        price: u64,
        assurance: Assurance,
        config: hellas_sdk::work_config::WorkConfig,
        content: hellas_store::content::DiskStore,
        runtime: &commonware_runtime::tokio::Context,
    ) -> super::CliResult<PaidWorkOptions> {
        let provider = self.paid_provider()?;
        Ok(PaidWorkOptions {
            content,
            config,
            provider: provider.address,
            provider_addrs: provider
                .addresses
                .iter()
                .chain(&self.addresses)
                .copied()
                .collect(),
            apple_policy: self.apple_policy()?,
            assurance,
            expected_price: price,
            acceptance: PaidAcceptance {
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
            timeout: self.timeout,
            context: std::sync::Arc::new(runtime.child("paid_work")),
        })
    }

    fn apple_policy(&self) -> Result<ApplePolicy, AttestationError> {
        ApplePolicy::from_requirements(
            self.require_apple_app_id.as_deref(),
            self.require_apple_cdhash.as_deref(),
        )
    }
}

#[cfg(test)]
use hellas_sdk::home::select_attempt;
#[cfg(test)]
use hellas_sdk::{home::select_policy, transact::PaidAttemptPath};

/// One deadline for the whole command, from `--timeout` on the command's
/// clock; without one, wait until it is done.
async fn bounded<T>(
    context: &commonware_runtime::tokio::Context,
    timeout: Option<Duration>,
    work: impl AsyncFnOnce(Option<SystemTime>) -> super::CliResult<T>,
) -> super::CliResult<T> {
    let deadline = timeout.map(|timeout| context.current() + timeout);
    work(deadline).await.map_err(|error| {
        match (timeout, error.downcast_ref::<ExecutionError>()) {
            (_, Some(e)) if e.unsupported_method() => {
                error.context(hellas_gateway::WorkGatewayError::IncompatiblePeer)
            }
            (Some(timeout), Some(ExecutionError::Stopped(RequestStopped::Deadline))) => {
                anyhow::anyhow!(
                    "exceeded --timeout {timeout:?}; rerun with the same job folder to recover its attempt"
                )
            }
            _ => error,
        }
    })
}

/// Preparation under the command's deadline.
async fn within<T>(
    context: &commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
    work: impl std::future::Future<Output = super::CliResult<T>>,
) -> super::CliResult<T> {
    hellas_sdk::execution::within(context, deadline, work)
        .await
        .map_err(ExecutionError::Stopped)?
}

/// A resolved backend and the command-owned attempt.
struct ResolvedBackend {
    backend: Backend,
    attempt: Option<PathBuf>,
    displayed_quote: Option<(hellas_kernel::TermsHash, u64, u64)>,
}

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
    /// Reading stdin spends the same timeout as execution. The detached reader
    /// may wait for EOF, but cannot keep the runtime alive after a timeout.
    async fn read_stdin<T: Send + 'static>(
        &mut self,
        context: &Context,
        read: impl FnOnce() -> super::CliResult<T> + Send + 'static,
    ) -> super::CliResult<T> {
        let (runtime, timeout) = (&context.context, self.client.timeout);
        let started = runtime.current();
        let input = bounded(runtime, timeout, async |deadline| {
            within(runtime, deadline, async {
                let (sender, input) = tokio::sync::oneshot::channel();
                std::thread::Builder::new().spawn(move || {
                    let _ = sender.send(read());
                })?;
                input.await.context("stdin reader stopped")?
            })
            .await
        })
        .await?;
        let spent = runtime
            .current()
            .duration_since(started)
            .unwrap_or_default();
        self.client.timeout = timeout.map(|timeout| timeout.saturating_sub(spent));
        Ok(input)
    }

    async fn open(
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
                let BackendState::Grant(grant) = context.target(spec).await?.state else {
                    unreachable!("access selects a grant")
                };
                let offer = grant.options.target.offer();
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
                let store = grant.options.model_content(node, &grant.transport).await?;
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
        job: ComputeJob,
        evidence: impl FnOnce(&Path) -> Option<PathBuf>,
        present: impl FnOnce(ModelResponse) -> super::CliResult<Sink> + Send,
    ) -> super::CliResult<()> {
        let evaluator = self.target.renderer()?;
        run_quoted(
            &self.client,
            self.target,
            context,
            self.pay,
            None,
            async |price| {
                Ok(Job::compute(
                    price,
                    evaluator,
                    job.environment,
                    job.plan,
                    job.inputs,
                    job.content,
                )
                .await?)
            },
            evidence,
            |_, completed, _| show_model_output(package, &completed.output, present),
        )
        .await
    }
}

fn show_model_output(
    package: &ModelPackage,
    output: &InvocationOutput,
    present: impl FnOnce(ModelResponse) -> super::CliResult<Sink>,
) -> super::CliResult<Sink> {
    present(package.decode(output)?)
}

/// Writes a media file, then shows its path. `path` may be a pipe, so even
/// opening it belongs to the output writer.
fn save_media(path: PathBuf, bytes: Vec<u8>) -> Sink {
    Box::new(move || {
        std::fs::write(&path, bytes)?;
        line(path.display().to_string())()
    })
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
                .local_content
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
        self,
        client: &ClientArgs,
        context: &Context,
        pay: u64,
        assurance: Assurance,
    ) -> super::CliResult<ResolvedBackend> {
        #[cfg(feature = "compute")]
        if self.local {
            ensure!(pay == 0, "local work is not paid; drop --pay");
            let content = self
                .content(context, None)
                .await?
                .context("local content is not prepared")?;
            return Ok(ResolvedBackend {
                backend: context
                    .target(TargetSpec::Local {
                        content,
                        gpu: self.native.gpu.config()?,
                        timeout: client.timeout.unwrap_or(Duration::from_secs(86_400)),
                    })
                    .await?,
                attempt: None,
                displayed_quote: None,
            });
        }
        let spec = match self.access {
            Some(ref file) => self.access_spec(file.clone(), client, assurance)?,
            None => {
                let config = client::config(client, context).await?;
                let content = hellas_sdk::chain_home::open_client_content(&config).await?;
                TargetSpec::Paid(Box::new(client.options_with_config(
                    pay,
                    assurance,
                    config,
                    content,
                    &context.context,
                )?))
            }
        };
        Ok(ResolvedBackend {
            backend: context.target(spec).await?,
            attempt: self.attempt,
            displayed_quote: None,
        })
    }
}

impl ResolvedBackend {
    async fn quote_price(&mut self, deadline: Option<SystemTime>) -> super::CliResult<u64> {
        let Some(quote) = self
            .backend
            .quote(deadline)
            .await
            .map_err(ExecutionError::from)?
        else {
            return Ok(0);
        };
        print_quote(&quote);
        self.displayed_quote = Some(quote_commitment(&quote));
        Ok(quote.policy.fixed_price)
    }

    /// Commands add their durable attempt to the same executor gateways use.
    async fn executor(
        &self,
        client: &ClientArgs,
        context: &Context,
        job: &Job,
    ) -> super::CliResult<(Executor, String)> {
        let mut executor = self
            .backend
            .executor(job, self.attempt.as_deref(), client.buy_again)
            .await?;
        executor.settle = client.settle;
        let displayed = self.displayed_quote;
        executor.funding.on_quote = Some(Arc::new(move |actual| {
            if displayed != Some(quote_commitment(actual)) {
                print_quote(actual);
            }
        }));
        let provider = match &self.backend.state {
            BackendState::Paid(paid) => paid.options.provider.to_string(),
            BackendState::Grant(grant) => {
                hellas_sdk::client::ProviderAddress::of(&grant.options.target.offer().provider)?
                    .to_string()
            }
            _ => hex::encode(context.producer.public_key().bytes()),
        };
        Ok((executor, provider))
    }

    async fn close(self) {
        if let BackendState::Paid(paid) = self.backend.state {
            paid.options.content.close().await;
        }
    }
}

fn quote_commitment(quote: &PaidQuote) -> (hellas_kernel::TermsHash, u64, u64) {
    (
        quote.terms.hash(),
        quote.policy.fixed_price,
        quote.funding_value,
    )
}

fn print_quote(quote: &PaidQuote) {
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
    note(format!(
        "Paid quote: {price} per job, {funding}. Fee payer {:?}.",
        terms.fee_payer
    ));
    note(format!(
        "Job deadlines from proposal (blocks): acceptance +{}, dispatch +{}, delivery +{}, payment +{}.",
        deadlines.acceptance.get(),
        deadlines.dispatch.get(),
        deadlines.terminal.get(),
        deadlines.payment.get()
    ));
    note(format!(
        "Horizon at height {}. Response {}, filing {}, evidence {}. Maximum unilateral wait after a start {}.",
        terms.horizon.get(),
        window(timing.response),
        window(timing.filing),
        window(timing.evidence),
        window(wait)
    ));
    match quote.observed_block_ms {
        Some(ms) => note(format!(
            "Estimates use {ms} ms per observed block. A chain halt freezes the windows."
        )),
        None => note("Block-rate estimate unavailable. A chain halt freezes the windows.".into()),
    }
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
        note(format!(
            "Side {side:?}: cap {}, deposit {}, job price max {}. Penalties: understate {}, violation {}, missed turn {}. First {} of forfeitures goes to the other side, remainder to {remainder}. Deposit {coverage}.",
            t.cap, t.deposit, t.job_price_max, p.understate, p.violation, p.miss, route.award
        ));
    }
}

/// A rendered model job at `price`.
/// Helper commands quote first: resolve the target, take its price (a paid
/// provider's quote, at most `pay`), build the job at that price, save it
/// (in `save`, or under the client state by digest) and run it once.
/// `evidence` names where the signed evidence goes, given the job folder.
#[allow(clippy::too_many_arguments)]
async fn run_quoted(
    client: &ClientArgs,
    target: TargetArgs,
    context: &Context,
    pay: Option<u64>,
    save: Option<PathBuf>,
    build: impl AsyncFnOnce(u64) -> super::CliResult<Job>,
    evidence: impl FnOnce(&Path) -> Option<PathBuf>,
    present: impl FnOnce(&Job, &Completed, &str) -> super::CliResult<Sink> + Send,
) -> super::CliResult<()> {
    bounded(&context.context, client.timeout, async |deadline| {
        let mut target = within(
            &context.context,
            deadline,
            target.resolve(
                client,
                context,
                pay.unwrap_or(0),
                client.assurance.unwrap_or_default(),
            ),
        )
        .await?;
        let result = async {
            let price = target.quote_price(deadline).await?;
            let job = client.apply_requirements(build(price).await?)?;
            let directory = save.unwrap_or_else(|| {
                context
                    .chain
                    .client()
                    .join("jobs")
                    .join(job.folder_digest().to_string())
            });
            job.save(&directory).await?;
            note(format!("job: {}", directory.display()));
            let evidence = evidence(&directory);
            execute(
                client,
                context,
                &mut target,
                &job,
                deadline,
                evidence.as_deref(),
                |completed, provider| present(&job, completed, provider),
            )
            .await
        }
        .await;
        target.close().await;
        result
    })
    .await
}

/// A saved job folder keeps its exact signed price: resolve its target, run
/// it once through the executor, keep the signed evidence in `evidence`,
/// then present it.
async fn run_job(
    client: &ClientArgs,
    target: TargetArgs,
    context: &Context,
    job: &Job,
    evidence: Option<&Path>,
    present: impl FnOnce(&Completed, &str) -> super::CliResult<Sink> + Send,
) -> super::CliResult<()> {
    let (assurance, policy) = job.required_trust(
        client.assurance.unwrap_or_default(),
        &client.apple_policy()?,
    )?;
    let mut effective = client.clone();
    (
        effective.require_apple_app_id,
        effective.require_apple_cdhash,
    ) = policy.into_pins();
    bounded(&context.context, client.timeout, async |deadline| {
        let mut target = within(
            &context.context,
            deadline,
            target.resolve(&effective, context, job.price(), assurance),
        )
        .await?;
        let result = execute(
            client,
            context,
            &mut target,
            job,
            deadline,
            evidence,
            present,
        )
        .await;
        target.close().await;
        result
    })
    .await
}

async fn execute(
    client: &ClientArgs,
    context: &Context,
    target: &mut ResolvedBackend,
    job: &Job,
    deadline: Option<SystemTime>,
    evidence: Option<&Path>,
    present: impl FnOnce(&Completed, &str) -> super::CliResult<Sink> + Send,
) -> super::CliResult<()> {
    let mut sources = std::collections::BTreeMap::<_, Vec<_>>::new();
    for hint in &client.source_hints {
        sources
            .entry(hint.id)
            .or_default()
            .push(hint.source.clone());
    }
    let job = &job
        .clone()
        .with_source_hints(hellas_store::content::SourceHints::new(sources)?);
    let runtime = &context.context;
    let (executor, provider) =
        within(runtime, deadline, target.executor(client, context, job)).await?;
    let stop = hellas_sdk::execution::stop_on(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    let result = |completed: &Completed| -> super::CliResult<Sink> {
        if let Some(directory) = evidence {
            save_outputs(directory, job, completed, &provider)?;
        }
        if let Outcome::Failed(reason) = &completed.output.outcome
            && !is_cut(job, completed)
        {
            bail!("work {} failed: {reason:?}", completed.work_id);
        }
        present(completed, &provider)
    };
    // The executor applies --timeout to this wait, and reports the attempt only
    // once its output is written. Ctrl-C ends the wait too.
    let deliver: Delivery<'_> = Box::new(|completed| {
        let sink = result(completed);
        let cut = is_cut(job, completed).then_some(completed.work_id);
        let shown = async move {
            tokio::select! {
                biased;
                shown = show(sink?) => shown?,
                _ = tokio::signal::ctrl_c() => bail!("interrupted while writing the result"),
            }
            // The caller's cap cut a response it still pays for: the prefix is
            // delivered above, and the exit status says it is incomplete.
            if let Some(work) = cut {
                bail!(
                    "work {work}: the response was cut by the response cap you signed; its delivered prefix is the output"
                );
            }
            Ok(())
        };
        Box::pin(async { shown.await.map_err(Into::into) })
    });
    let completed = executor
        .run(
            runtime,
            job,
            &context.producer,
            deadline,
            stop,
            Default::default(),
            deliver,
        )
        .await?;
    if let Some(paid) = completed.paid
        && let Some(payout) = paid.settled
    {
        note(format!(
            "settled channel {}: provider payout {payout}",
            paid.channel_id
        ));
    }
    Ok(())
}

pub async fn run(args: TransactArgs, context: &Context) -> super::CliResult<()> {
    // Load every input before network activity or an owner approval.
    let Some(job) = args.job.as_deref() else {
        let runtime = &context.context;
        return bounded(runtime, args.client.timeout, async |deadline| {
            within(runtime, deadline, client::settle(&args.client, context)).await
        })
        .await;
    };
    let job = Job::load(job).await?;
    #[cfg(feature = "compute")]
    if args.target.local {
        job.check_local_requirements()?;
    }
    let output = args.output.as_deref();
    run_job(
        &args.client,
        args.target,
        context,
        &job,
        output,
        |completed, provider| present_job(&job, completed, provider, output),
    )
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
            text = format!(
                "output-0000 (base64): {}\n",
                STANDARD.encode(http_body(job, completed)?)
            );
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
    let assurance = args.client.assurance.unwrap_or_default();
    let target = args.target;
    bounded(&context.context, args.client.timeout, async |deadline| {
        let mut target = within(
            &context.context,
            deadline,
            target.resolve(&args.client, context, args.pay.unwrap_or(0), assurance),
        )
        .await?;
        let result = async {
            let price = target.quote_price(deadline).await?;
            let policy = within(&context.context, deadline, async {
                Ok(target
                    .backend
                    .render_policy()
                    .await
                    .map_err(ExecutionError::from)?)
            })
            .await?;
            let policy = policy
                .context("local execution runs Compute jobs; Fetch needs --provider or --access")?;
            let job = args.client.apply_requirements(quoted_fetch_job(
                &policy,
                &contract,
                request,
                &args.product,
                args.max_response_bytes.is_none(),
                price,
                assurance,
            )?)?;
            let directory = args.save_job.clone().unwrap_or_else(|| {
                context
                    .chain
                    .client()
                    .join("jobs")
                    .join(job.folder_digest().to_string())
            });
            job.save(&directory).await?;
            note(format!("job: {}", directory.display()));
            execute(
                &args.client,
                context,
                &mut target,
                &job,
                deadline,
                None,
                |completed, provider| {
                    let body = http_body(&job, completed)?;
                    let (path, wording) = (args.output.clone(), wording(provider, &job, completed));
                    Ok(Box::new(move || {
                        if let Some(path) = path {
                            write(&path, &body)?;
                        } else {
                            let mut output = std::io::stdout().lock();
                            output.write_all(&body)?;
                            output.flush()?;
                        }
                        note(wording);
                        Ok(())
                    }))
                },
            )
            .await
        }
        .await;
        target.close().await;
        result
    })
    .await
}

fn quoted_fetch_job(
    policy: &hellas_rpc::protocol::invocation::InvocationPolicy,
    contract: &hellas_rpc::FetchContract,
    request: hellas_fetch::http::HttpFetchRequest,
    product: &FetchProductArgs,
    default_cap: bool,
    price: u64,
    assurance: Assurance,
) -> super::CliResult<Job> {
    use hellas_client::fetch::{FetchProduct, FetchSelectError, ResponseCap};
    let product = match (product.fetch_resource, product.generic) {
        (Some(resource), _) => FetchProduct::Resource(resource),
        (None, true) => FetchProduct::Generic,
        (None, false) => FetchProduct::Any,
    };
    let cap = if default_cap {
        ResponseCap::Product
    } else {
        ResponseCap::Given
    };
    hellas_client::fetch::fetch_job(policy, contract, request, product, cap, price, assurance)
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

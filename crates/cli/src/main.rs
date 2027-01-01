#![recursion_limit = "256"]

use hellas_private::StoreLocation;

use clap::{Parser, Subcommand};
use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, tokio::Context};
use iroh::EndpointId;
use std::net::SocketAddr;
use std::path::PathBuf;
mod compute;
mod content_configuration;
mod wrap;

mod commands;
mod hub;
mod identity;
#[cfg(unix)]
mod machines;
#[cfg(feature = "otel")]
mod metrics;
mod owner;
mod platform_hardening;
mod stdio;
mod tracing_config;

/// Commands that act for the principal create its home key on first use.
/// Job commands create it only when they pay or use a grant.
fn acts_for_principal(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Contact { .. }
            | Commands::Share(_)
            | Commands::Identity {
                command: IdentityCommand::Init
            }
            | Commands::Pair { .. }
            | Commands::Faucet { .. }
    )
}

#[derive(Parser)]
#[command(name = "hellas")]
#[command(version = option_env!("GIT_REV").unwrap_or(env!("CARGO_PKG_VERSION")))]
#[command(about = "Hellas node CLI")]
struct Cli {
    /// Select a compiled chain (default: the most senior compiled chain).
    #[arg(long, global = true, conflicts_with = "chain_config")]
    chain: Option<String>,

    /// Complete independently authenticated custom chain profile.
    #[arg(long, global = true, value_name = "FILE")]
    chain_config: Option<PathBuf>,
    /// Process state home (default: $HOME/.hellas).
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,

    /// Durability of what is saved: process crashes only, or also OS crash/power loss.
    #[arg(long, global = true, default_value = "crash")]
    durability: hellas_private::Durability,

    #[command(flatten)]
    owner: owner::OwnerArgs,

    /// A device identity file held outside the home; it must exist.
    /// Default: `identity` in the home, created on first use.
    #[arg(long, global = true, value_name = "FILE")]
    identity: Option<PathBuf>,

    /// Also append tracing output to this file.
    #[arg(long = "log-file", global = true)]
    log_file: Option<PathBuf>,

    /// A private one-line Hugging Face token file (or `credential:NAME`,
    /// `-` for stdin, `/dev/fd/N`), sent only to HF origins. Without it, Hub
    /// requests are anonymous.
    #[arg(long, global = true, value_name = "FILE")]
    hf_token_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Create this home's device identity and principal key if they do not exist
    Init,
    /// Print the node ID (hex public key) derived from the identity file
    ShowNodeId,
    /// Print the ContentId of the canonical enrollment bundle
    ShowEnrollmentId,
    /// Write this node's canonical enrollment, which operators pin to reach it
    ExportEnrollment {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

// Parsed once at startup and immediately destructured; boxing the large
// variants would buy nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Commands {
    #[cfg(unix)]
    /// Create, list and destroy machines through a configured provider.
    Machines(machines::MachinesArgs),
    /// Print the one `hellas-contact:` string to send to someone who will
    /// share with you: your principal, signed, and this device.
    Contact {
        /// The name you introduce yourself by (default: $USER).
        #[arg(long)]
        name: Option<String>,
    },
    /// Give a contact metered access to a node you administer.
    Share(commands::admin::ShareArgs),
    /// Sign in to or out of an upstream that a configuration serves with OAuth.
    Upstreams {
        #[command(subcommand)]
        command: commands::upstreams::UpstreamsCommand,
    },
    /// Import an access file or claim a fresh node with its invitation.
    Pair {
        /// Path to an access file or the `hellas-invite:...` line from the node.
        #[arg(value_name = "FILE_OR_INVITE")]
        invite: String,
        /// Name for the paired node in this home.
        #[arg(long, default_value = "default")]
        name: String,
    },
    /// Administer node authority and settings.
    Admin(commands::admin::AdminArgs),
    /// Run the stateful daemon, with live edits or declarative desired state.
    Serve {
        #[command(flatten)]
        args: commands::daemon::ServeArgs,
        #[cfg(feature = "otel")]
        #[arg(long)]
        metrics_port: Option<u16>,
        #[cfg(feature = "otel")]
        #[arg(long, default_value = "127.0.0.1")]
        metrics_addr: std::net::IpAddr,
    },
    /// Serve models from foreground flags or TOML, without saving routing configuration.
    Gateway {
        #[command(flatten)]
        args: commands::daemon::GatewayArgs,
        #[cfg(feature = "otel")]
        #[arg(long)]
        metrics_port: Option<u16>,
        #[cfg(feature = "otel")]
        #[arg(long, default_value = "127.0.0.1")]
        metrics_addr: std::net::IpAddr,
    },
    /// Replace the node's daemon configuration from a TOML file.
    Configure {
        #[command(flatten)]
        control: commands::daemon::ControlArgs,
        config: PathBuf,
    },
    Backend {
        #[command(flatten)]
        control: commands::daemon::ControlArgs,
        #[command(subcommand)]
        command: commands::daemon::BackendCommand,
    },
    Route {
        #[command(flatten)]
        control: commands::daemon::ControlArgs,
        #[command(subcommand)]
        command: commands::daemon::RouteCommand,
    },
    Routes {
        #[command(flatten)]
        control: commands::daemon::ControlArgs,
    },
    /// Query a remote node via RPC
    Rpc {
        /// Node ID to check
        node_id: EndpointId,
        /// Direct UDP address hint for the target node. Repeat or use commas.
        #[arg(long = "address", value_delimiter = ',')]
        node_addrs: Vec<SocketAddr>,
    },
    #[command(flatten)]
    Job(commands::transact::JobCommand),
    /// Print the program manifests or content-addressed model reference.
    Program {
        /// Print the evaluator-independent hellas:// model reference.
        #[arg(long)]
        model_id: bool,
        #[command(flatten)]
        companions: hub::Companions,
        #[arg(value_name = "MODEL")]
        model: PathBuf,
        /// The registered renderer (evaluator id) the program is compiled for.
        #[arg(
            long,
            value_name = "EVALUATOR",
            required_unless_present = "model_id",
            conflicts_with = "model_id"
        )]
        backend: Option<String>,
    },
    /// Inspect and manage node content with Owner authority.
    Store(commands::store::StoreArgs),
    /// Get devnet coins for this principal from a public faucet account.
    Faucet {
        #[arg(long, default_value_t = commands::faucet::DEFAULT_AMOUNT)]
        amount: u64,
    },
    /// Query or run Hellas chain components
    Chain {
        #[command(subcommand)]
        command: commands::chain::ChainCommand,
    },
    /// Inspect the local identity file
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Discover peers and log network events
    Monitor {
        /// Stop monitoring after N seconds (default: run until Ctrl+C)
        #[arg(long = "timeout-secs")]
        timeout_secs: Option<u64>,
        /// Disable peer interrogation RPCs (health + known peers)
        #[arg(long = "no-interrogate", default_value_t = false)]
        no_interrogate: bool,
    },
}

fn main() {
    // SafeRuntime launches the current executable as a worker child. This
    // must run before Tokio creates worker threads and before clap, tracing,
    // or any stdout-producing command so the child speaks only Catena's worker
    // protocol on stdout.
    #[cfg(feature = "compute")]
    match hellas_executor::child_main() {
        Ok(true) => return,
        Ok(false) => {}
        Err(error) => {
            stdio::fatal(
                format!("error: failed to start Catena worker: {error}"),
                None,
            );
            std::process::exit(1);
        }
    }

    platform_hardening::install_fatal_panic_hook();
    let cli = Cli::parse();
    let workers = std::thread::available_parallelism().unwrap_or(std::num::NonZeroUsize::MIN);
    commonware_runtime::tokio::Runner::new(
        commonware_runtime::tokio::Config::new().with_worker_threads(workers),
    )
    .start(|context| async_main(context, cli));
}

// All diagnostics and exporters share one exit budget. A blocked sink must
// not hold the process open after the command has finished.
async fn drain(
    context: &Context,
    tracer: Option<tracing_config::TracerGuard>,
    error: Option<String>,
) {
    let logs = async {
        if let Some(tracer) = tracer {
            tracer.shutdown().await;
        }
    };
    tokio::select! {
        _ = futures::future::join(logs, stdio::flush(error)) => {}
        () = context.sleep(std::time::Duration::from_secs(1)) => {}
    }
}

async fn startup_error(context: &Context, code: i32, error: impl std::fmt::Display) -> ! {
    drain(context, None, Some(format!("{error:#}"))).await;
    std::process::exit(code)
}

async fn async_main(context: Context, cli: Cli) {
    let home = match identity::resolve_home(cli.home.as_deref()) {
        Ok(home) => StoreLocation::from_home(&home, cli.durability),
        Err(error) => startup_error(&context, 2, error).await,
    };
    let selected_chain = if let Some(path) = &cli.chain_config {
        hellas_sdk::work_config::load_chain_profile(path).map_err(anyhow::Error::from)
    } else if let Some(name) = &cli.chain {
        hellas_chain::genesis::Chain::parse(name)
            .map(hellas_chain::genesis::ChainProfile::known)
            .ok_or_else(|| anyhow::anyhow!("unknown compiled chain {name}"))
    } else {
        Ok(hellas_chain::genesis::ChainProfile::known(
            hellas_chain::genesis::Chain::default(),
        ))
    };
    let selected_chain = match selected_chain {
        Ok(chain) => chain,
        Err(error) => startup_error(&context, 2, error).await,
    };
    if matches!(&cli.command, Commands::Serve { .. })
        && let Err(err) = platform_hardening::harden_provider_process()
    {
        startup_error(
            &context,
            1,
            format!("failed to harden provider process: {err}"),
        )
        .await;
    }
    #[cfg(feature = "otel")]
    let metrics = match &cli.command {
        Commands::Serve {
            metrics_port,
            metrics_addr,
            ..
        }
        | Commands::Gateway {
            metrics_port,
            metrics_addr,
            ..
        } => metrics_port.map(|port| {
            (
                (*metrics_addr, port).into(),
                metrics::MetricsBundle::default(),
            )
        }),
        _ => None,
    };
    let tracer_provider = tracing_config::init_tracing(
        cli.log_file.as_deref(),
        #[cfg(feature = "otel")]
        metrics.as_ref().map(|(_, bundle)| &bundle.registry),
    );
    let result = dispatch(
        cli,
        home,
        selected_chain,
        &context,
        #[cfg(feature = "otel")]
        metrics,
    )
    .await;
    let error = result.as_ref().err().map(|err| format!("{err:#}"));
    drain(&context, Some(tracer_provider), error).await;
    if result.is_err() {
        std::process::exit(1);
    }
}

async fn dispatch(
    mut cli: Cli,
    home: StoreLocation,
    selected_chain: hellas_chain::genesis::ChainProfile,
    context: &Context,
    #[cfg(feature = "otel")] metrics: Option<(SocketAddr, metrics::MetricsBundle)>,
) -> anyhow::Result<()> {
    // Standard input supplies one input per invocation: a command reading
    // its own input there claims it before any secret flag is read.
    if let Commands::Job(job) = &mut cli.command {
        job.claim_stdin()?;
    }
    if let Some(path) = &cli.hf_token_file {
        let token = match commands::daemon::key_input(path)? {
            commands::daemon::KeyInput::Value(value) => hellas_store::hf::Token::Value(value),
            commands::daemon::KeyInput::File(path) => {
                hellas_store::hf::Token::File(hellas_private::KeyFile::new(path))
            }
        };
        if hellas_store::hf::set_token(token).is_err() {
            anyhow::bail!("the Hugging Face token is set once");
        }
    }
    let content_dir = home.child("content");
    let home = match &cli.command {
        Commands::Serve { args, .. } if let Some(dir) = &args.secrets_dir => {
            StoreLocation::from_home(&std::path::absolute(dir)?, home.durability())
        }
        _ => home,
    };
    let owner = cli.owner.load(&home).and_then(|owner| match owner {
        None if acts_for_principal(&cli.command) => {
            hellas_sdk::identity::principal(&home).map(Some)
        }
        owner => Ok(owner),
    })?;
    let passkey = owner
        .as_ref()
        .map(|key| key as &dyn hellas_authority::authenticator::Authenticator);

    // Chain commands carry their own authentication material and transport.
    // Running them must not create an unrelated provider identity as a side
    // effect; in particular, validator config generation runs in a pure Nix
    // build where there is deliberately no writable home directory.
    let command = match cli.command {
        Commands::Admin(
            args @ commands::admin::AdminArgs {
                command: commands::admin::AdminCommand::InspectOffline { .. },
                ..
            },
        ) => {
            return commands::admin::inspect_offline(args, &home).await;
        }
        #[cfg(unix)]
        Commands::Machines(args) => {
            return machines::run(args, context).await;
        }
        Commands::Upstreams { command } => {
            return commands::upstreams::run(command, context).await;
        }
        Commands::Program {
            model_id,
            companions,
            model,
            backend,
        } => {
            let model = hub::Revisions::default()
                .pin_spec(&companions.spec(&model))
                .await?;
            if model_id {
                println!("hellas://{}", model.identify().await?);
            } else {
                let backend = backend
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("missing evaluator"))?;
                for program in model.open(backend, None).await?.programs()? {
                    println!(
                        "{}/{}",
                        program.application().evaluator(),
                        program.content_id()
                    );
                }
            }
            return Ok(());
        }
        Commands::Store(args) if args.profile.is_none() => {
            return commands::store::run(args, &home, None, passkey, context).await;
        }
        Commands::Faucet { amount } => {
            return commands::faucet::faucet(
                amount,
                owner.as_ref().expect("the faucet pays the principal"),
                &selected_chain,
                context,
            )
            .await;
        }
        Commands::Chain { command } => {
            return commands::chain::run(command, owner.as_ref(), &selected_chain, &home, context)
                .await;
        }
        command => command,
    };

    // Before anything binds, and before any other startup work.
    let local_identity = match &cli.identity {
        Some(path) => hellas_sdk::identity::load_existing(path)?,
        None => hellas_sdk::identity::load_or_create(&home.join("identity"))?,
    };
    let secret_key = local_identity.transport_key.clone();

    match command {
        Commands::Contact { name } => {
            let name = match name {
                Some(name) => name,
                None => std::env::var("USER")
                    .map_err(|_| anyhow::anyhow!("pass --name: $USER is not set"))?,
            };
            let passkey = passkey.expect("a contact acts for the principal");
            let contact =
                commands::contributions::contact(&name, passkey, &local_identity.node_key).await?;
            println!("{contact}");
            Ok(())
        }
        Commands::Share(args) => {
            commands::admin::share(args, &local_identity, passkey, &home, context).await
        }
        Commands::Admin(args) => {
            commands::admin::run(args, &local_identity, passkey, &home, context).await
        }
        Commands::Pair { invite, name } => {
            let passkey = passkey.expect("pairing acts for the principal");
            commands::admin::pair(&invite, &name, &local_identity, passkey, &home, context).await
        }
        Commands::Store(args) => {
            commands::store::run(args, &home, Some(&local_identity), passkey, context).await
        }

        Commands::Serve { args, .. } => {
            commands::daemon::serve(
                &home,
                &local_identity,
                owner.as_ref(),
                &selected_chain,
                args,
                content_dir,
                context,
                #[cfg(feature = "otel")]
                metrics,
            )
            .await
        }
        Commands::Gateway { args, .. } => {
            commands::daemon::gateway(
                args,
                &home,
                &local_identity,
                owner.as_ref(),
                &selected_chain,
                context,
                #[cfg(feature = "otel")]
                metrics,
            )
            .await
        }
        Commands::Configure { control, config } => {
            commands::admin::daemon(
                control,
                Some(commands::daemon::Edit::Configure(config)),
                &local_identity,
                passkey,
                &home,
                context,
            )
            .await
        }
        Commands::Backend { control, command } => {
            commands::admin::daemon(
                control,
                Some(commands::daemon::Edit::Backend(command)),
                &local_identity,
                passkey,
                &home,
                context,
            )
            .await
        }
        Commands::Route { control, command } => {
            commands::admin::daemon(
                control,
                Some(commands::daemon::Edit::Route(command)),
                &local_identity,
                passkey,
                &home,
                context,
            )
            .await
        }
        Commands::Routes { control } => {
            commands::admin::daemon(control, None, &local_identity, passkey, &home, context).await
        }
        Commands::Rpc {
            node_id,
            node_addrs,
        } => commands::rpc::run(node_id, node_addrs, secret_key).await,
        Commands::Job(job) => {
            job.run(hellas_sdk::home::Home::new(
                &local_identity,
                owner.as_ref(),
                &home,
                &selected_chain,
                context.child("job"),
            )?)
            .await
        }
        Commands::Program { .. } => {
            unreachable!("model commands handled before identity load")
        }
        Commands::Chain { .. } | Commands::Faucet { .. } => {
            unreachable!("chain commands handled before identity load")
        }
        #[cfg(unix)]
        Commands::Machines(_) => {
            unreachable!("management commands handled before identity load")
        }
        Commands::Upstreams { .. } => {
            unreachable!("upstream sign-in is handled before identity load")
        }
        Commands::Identity { command } => match command {
            IdentityCommand::Init => Ok(()),
            IdentityCommand::ShowNodeId => commands::identity::show_node_id(&secret_key),
            IdentityCommand::ShowEnrollmentId => {
                commands::identity::show_enrollment_id(&local_identity.enrollment)
            }
            IdentityCommand::ExportEnrollment { out } => {
                commands::identity::export_enrollment(&local_identity.enrollment, out.as_deref())
            }
        },
        Commands::Monitor {
            timeout_secs,
            no_interrogate,
        } => commands::monitor::run(timeout_secs, !no_interrogate, secret_key, context).await,
    }
}

#[cfg(feature = "compute")]
mod parsers;
#[cfg(test)]
mod tests;

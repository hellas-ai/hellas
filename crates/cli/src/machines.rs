//! Client-side allocation. A provisioned machine is administered as a normal node.
use anyhow::{Context as _, Result};
use commonware_runtime::Supervisor as _;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct MachinesArgs {
    /// HTTP secret-source configuration: explicit env, file/refresh or secret store.
    #[arg(long, global = true)]
    credential_source: Option<PathBuf>,
    #[arg(long, global = true)]
    provider_config: Option<PathBuf>,
    #[command(subcommand)]
    command: MachineCommand,
}
#[derive(clap::Subcommand)]
enum MachineCommand {
    Create {
        #[arg(long)]
        spec: PathBuf,
    },
    List,
    Destroy {
        id: String,
    },
}
pub async fn run(args: MachinesArgs, context: &commonware_runtime::tokio::Context) -> Result<()> {
    let source = args
        .credential_source
        .context("--credential-source is required")?;
    let credential = serde_json::from_slice(&hellas_private::read_bounded_regular_file(
        &source,
        64 * 1024,
    )?)
    .context("invalid provider credential source")?;
    let config_path = args
        .provider_config
        .context("--provider-config is required")?;
    let config: hellas_cloud::ProviderConfig = serde_json::from_slice(
        &hellas_private::read_bounded_regular_file(&config_path, 64 * 1024)?,
    )
    .context("invalid provider configuration")?;
    let provider = hellas_cloud::open(credential, config, context.child("cloud"))?;
    match args.command {
        MachineCommand::Create { spec } => {
            let spec = serde_json::from_slice(&hellas_private::read_bounded_regular_file(
                &spec,
                64 * 1024,
            )?)?;
            println!("{}", serde_json::to_string(&provider.create(&spec).await?)?);
        }
        MachineCommand::List => println!("{}", serde_json::to_string(&provider.list().await?)?),
        MachineCommand::Destroy { id } => provider.destroy(&id).await?,
    }
    Ok(())
}

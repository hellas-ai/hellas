//! `hellas login`: an OAuth device sign-in kept in Hellas's own secret store.
use super::CliResult;
use hellas_providers::{LoginProvider, OAuthLogin};
use std::path::PathBuf;

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Provider {
    Xai,
    Openai,
}

#[derive(clap::Args)]
pub struct LoginArgs {
    provider: Provider,
    /// The OAuth client id to sign in as. Hellas has no registered client of
    /// its own, so the operator supplies one the provider issued for this use.
    #[arg(long)]
    client_id: String,
    /// The name credentials use in `oauth = { login = NAME }` (default: the provider).
    #[arg(long)]
    name: Option<String>,
    /// Keep the login in private files under DIR instead of the native store.
    #[arg(long, value_name = "DIR")]
    directory: Option<PathBuf>,
}

pub async fn run(args: LoginArgs, context: &commonware_runtime::tokio::Context) -> CliResult {
    let (provider, default) = match args.provider {
        Provider::Xai => (LoginProvider::Xai, "xai"),
        Provider::Openai => (LoginProvider::Openai, "openai"),
    };
    let reference = OAuthLogin {
        login: args.name.unwrap_or_else(|| default.into()),
        directory: args.directory.map(std::path::absolute).transpose()?,
    };
    let store = reference.store()?;
    let login = hellas_providers::sign_in(
        provider,
        provider.issuer(),
        args.client_id,
        hellas_rpc::HttpTrustRoots::WebPki,
        context,
        |url, code| println!("Open {url} in any browser and enter the code {code}"),
    )
    .await?;
    let name = reference.login.clone();
    tokio::task::spawn_blocking(move || login.save(&store, &name)).await??;
    let directory = reference
        .directory
        .map(|directory| format!(", directory = {:?}", directory.display().to_string()))
        .unwrap_or_default();
    println!(
        "Signed in. Credentials refer to it with: oauth = {{ login = {:?}{directory} }}",
        reference.login
    );
    println!("Run one process per login: a second one refreshing it logs the first out.");
    Ok(())
}

//! `hellas upstreams login|logout`: an upstream's OAuth device sign-in, kept
//! in Hellas's own secret store. One account per upstream.
use super::CliResult;
use anyhow::Context as _;
use hellas_providers::sign_in;
use std::path::PathBuf;

#[derive(clap::Subcommand)]
pub enum UpstreamsCommand {
    /// Sign in to an upstream whose configuration sets `oauth`. Prints a URL
    /// and a code to enter in any browser; signing in again replaces the
    /// stored tokens.
    Login {
        /// The serve or gateway TOML configuration naming the upstream.
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        upstream: String,
        /// The OAuth client to sign in as, when the configuration names none.
        /// Hellas has no registered client of its own.
        #[arg(long)]
        client_id: Option<String>,
    },
    /// Delete an upstream's stored sign-in. Nothing is revoked at the vendor.
    /// A node already serving the upstream keeps the access token it holds
    /// until that token expires, at most 24 hours after it was issued, and
    /// stops at its next refresh, which fails "signed out".
    Logout {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        upstream: String,
    },
}

pub async fn run(
    command: UpstreamsCommand,
    context: &commonware_runtime::tokio::Context,
) -> CliResult {
    match command {
        UpstreamsCommand::Login {
            config,
            upstream,
            client_id,
        } => {
            let oauth = super::daemon::upstream_login(&config, &upstream)?;
            let client_id = client_id.or_else(|| oauth.client_id.clone()).context(
                "pass --client-id or set oauth.client_id: Hellas has no OAuth client of its own",
            )?;
            let (store, account) = oauth.entry()?;
            let login = sign_in(
                oauth.login,
                oauth.login.issuer(),
                client_id,
                hellas_fetch::HttpTrustRoots::WebPki,
                context,
                |url, code| println!("Open {url} in any browser and enter the code {code}"),
            )
            .await?;
            tokio::task::spawn_blocking(move || login.save(&store, &account)).await??;
            println!("Signed in upstream {upstream}.");
            println!(
                "Serve it from one process: two processes refreshing one sign-in log each other out."
            );
        }
        UpstreamsCommand::Logout { config, upstream } => {
            let (store, account) = super::daemon::upstream_login(&config, &upstream)?.entry()?;
            let deleted = tokio::task::spawn_blocking(move || store.delete(&account)).await??;
            if deleted {
                println!("Signed out of upstream {upstream}.");
                println!(
                    "A node already serving it keeps its current access token until that expires (at most {} hours after it was issued), then stops at its next refresh. Nothing is revoked at the vendor.",
                    hellas_providers::MAX_TOKEN_LIFETIME.as_secs() / 3600
                );
            } else {
                println!("Upstream {upstream} was not signed in.");
            }
        }
    }
    Ok(())
}

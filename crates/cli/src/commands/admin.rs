//! Checked node administration through a paired or local profile.
use anyhow::Context as _;
use std::path::{Path, PathBuf};
mod node;
pub(super) use node::{connect_local, connect_remote};
pub use node::{daemon, gateway_authority, inspect_offline, pair, run, share};
pub(crate) const CONTROL_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Each paired node's profile is `<home>/nodes/NAME/profile.json`.
fn paired_nodes(home: &Path) -> PathBuf {
    home.join("nodes")
}

fn default_profile(home: &Path) -> anyhow::Result<PathBuf> {
    let directory = paired_nodes(home);
    let mut paired = None;
    match std::fs::read_dir(&directory) {
        Ok(entries) => {
            for entry in entries {
                let profile = entry?.path().join("profile.json");
                if profile.try_exists()? {
                    anyhow::ensure!(paired.is_none(), "several paired nodes: pass --profile");
                    paired = Some(profile);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", directory.display()));
        }
    }
    if let Some(profile) = paired {
        return Ok(profile);
    }
    let local = home.join(super::bootstrap::STARTUP_PROFILE);
    anyhow::ensure!(
        local.try_exists()?,
        "no paired node or local owner profile in {}: run `hellas pair INVITE`, \
         start `hellas --passkey KEY serve --config FILE` in this home, or pass --profile",
        home.display()
    );
    Ok(local)
}

#[derive(clap::Args)]
pub struct AdminArgs {
    /// Private application credential and independently provisioned server
    /// trust. Defaults to the only paired node, or the local owner if none.
    #[arg(long, global = true)]
    pub profile: Option<PathBuf>,
    /// Local node socket; defaults to this identity's control.sock.
    #[arg(long, global = true, conflicts_with_all = ["node_enrollment", "addresses"])]
    pub control_socket: Option<PathBuf>,
    /// The remote node's enrollment file or exact transport pin, verified out of band.
    #[arg(long = "node", global = true)]
    pub node_enrollment: Option<String>,
    #[arg(
        long = "address",
        global = true,
        value_delimiter = ',',
        requires = "node_enrollment"
    )]
    pub addresses: Vec<std::net::SocketAddr>,
    #[command(subcommand)]
    pub command: AdminCommand,
}

/// Give a contact metered access to one resource of a node you administer,
/// as an access file bound to the contact's device. Rerunning with the same
/// contact and resource revises that one share.
#[derive(clap::Args)]
pub struct ShareArgs {
    /// Acknowledge sharing a resource that permits arbitrary Compute programs.
    #[arg(long)]
    pub knowingly_unsafe: bool,
    /// The `hellas-contact:...` string the contact sent you.
    #[arg(long, value_name = "CONTACT")]
    pub to: String,
    /// New private access file to hand to the contact; the secret is never printed.
    #[arg(long)]
    pub out: PathBuf,
    /// The configured resource name (default: the node's only resource).
    #[arg(long)]
    pub resource: Option<String>,
    /// A budget limit METER:WINDOW:AMOUNT, e.g. `requests:total:100`; repeat
    /// for each. Without any, only concurrency bounds the share.
    #[arg(long = "limit", value_parser = parse_limit)]
    pub limits: Vec<hellas_authority::model::grant::budget::Limit>,
    /// Requests per day; required, with the two input quotas, for a metered
    /// resource (one with a generation profile).
    #[arg(long)]
    pub requests_per_day: Option<std::num::NonZeroU64>,
    /// Uncached input tokens per day; required for a metered resource.
    #[arg(long)]
    pub input_tokens_per_day: Option<std::num::NonZeroU64>,
    /// Input tokens per day the vendor serves from its prompt cache; required
    /// for a metered resource. They still count against the owner's vendor
    /// usage, at a discount the vendor sets.
    #[arg(long)]
    pub cached_input_tokens_per_day: Option<std::num::NonZeroU64>,
    /// Input tokens per day the vendor writes to its prompt cache; required
    /// for a metered resource. The vendor may bill them above plain input.
    #[arg(long)]
    pub cache_write_tokens_per_day: Option<std::num::NonZeroU64>,
    /// Jobs the contact may run at once, for example one per agent and
    /// subagent. Each job in flight may end without verified usage before the
    /// first such job settles, so this is the share's exposure to unpaid input.
    #[arg(long, default_value_t = std::num::NonZeroU16::MIN)]
    pub max_in_flight: std::num::NonZeroU16,
    /// The longest one job may run, e.g. `15m` (default: the resource's
    /// execution timeout).
    #[arg(long, value_parser = crate::commands::transact::duration)]
    pub max_job: Option<std::time::Duration>,
    /// How long the share's grant and credential stay valid, e.g. `30d`.
    #[arg(long, default_value = "30d", value_parser = crate::commands::transact::duration)]
    pub expires: std::time::Duration,
    /// Provider display name shown to the contact.
    #[arg(long)]
    pub label: Option<String>,
    /// Defaults to the only paired node, or the local owner if none.
    #[arg(long)]
    pub profile: Option<PathBuf>,
    /// Local node socket for a local profile; defaults to this home's control.sock.
    #[arg(long)]
    pub control_socket: Option<PathBuf>,
}

#[derive(clap::Args)]
pub struct OfflineArgs {
    /// Exclusively locked node store; the daemon must be stopped.
    #[arg(long)]
    pub journal: PathBuf,
    /// JSON GrantSpec for the administrator's exact rights and issuance ceiling.
    #[arg(long)]
    pub administrator: PathBuf,
    /// JSON GrantSpec bounding the initial application credential.
    #[arg(long)]
    pub credential_scope: PathBuf,
    /// JSON CredentialHolder naming the node key of the device that will
    /// hold the initial credential.
    #[arg(long)]
    pub holder: PathBuf,
    /// New private credential file, published only after durable initialization.
    #[arg(long)]
    pub credential_out: PathBuf,
}

#[derive(clap::Subcommand)]
pub enum AdminCommand {
    /// Renew/rebind the stopped local provider's owner scope and canonical credential.
    RebindLocal {
        #[arg(long)]
        expected_revision: u64,
    },
    /// Inspect one record or one bounded metadata page using a JSON InspectionQuery.
    Inspect { command: PathBuf },
    /// Read administration metadata while the daemon is stopped. No passkey needed.
    InspectOffline {
        #[arg(long)]
        journal: PathBuf,
        command: PathBuf,
    },
    /// Read private node status using the profile's selected grant.
    Status,
    /// Bind the provider enrollment of an authority bootstrapped without one.
    BindProvider {
        /// Canonical provider enrollment bytes.
        #[arg(long)]
        enrollment: PathBuf,
    },
    /// Apply a typed JSON authority GrantCommand, including its explicit authorization.
    Grant { command: PathBuf },
    /// Issue an application credential, bounded by a JSON GrantSpec.
    IssueCredential {
        #[arg(long)]
        scope: PathBuf,
        /// JSON CredentialHolder: the holding device's node key, or a bearer.
        #[arg(long)]
        holder: PathBuf,
        /// New private output file; the secret is never printed.
        #[arg(long)]
        credential_out: PathBuf,
    },
    /// Revoke an application credential and its live authenticated sessions.
    RevokeCredential {
        #[arg(long)]
        credential_id: String,
        #[arg(long)]
        expected_revision: u64,
    },
    /// Apply a typed JSON WorkControlCommand using the profile's selected
    /// grant, or one of the named Work commands.
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Work {
        #[arg(required = true)]
        command: Option<PathBuf>,
        /// Write the one selected signed offer to this file.
        #[arg(long)]
        offer_out: Option<PathBuf>,
        #[command(subcommand)]
        action: Option<WorkAction>,
    },
    /// Initialize an empty node store and issue the first application credential.
    Bootstrap {
        #[arg(long)]
        root_grant: String,
        #[command(flatten)]
        state: OfflineArgs,
        /// JSON GrantSpec for a bearer credential (`gateway.invoke` only),
        /// issued by the administrator's passkey session on the new
        /// authority; local HTTP clients present it.
        #[arg(long, requires = "bearer_out")]
        bearer_scope: Option<PathBuf>,
        /// New private file for that bearer credential.
        #[arg(long, requires = "bearer_scope")]
        bearer_out: Option<PathBuf>,
    },
    /// Replace lost administration offline; invalidate prior credentials and sessions.
    Recover {
        #[arg(long)]
        expected_revision: u64,
        #[command(flatten)]
        state: OfflineArgs,
    },
}

#[derive(clap::Subcommand)]
pub enum WorkAction {
    /// Publish fixed-price offers using the named resource's execution limits.
    Publish {
        #[arg(long)]
        resource: String,
        /// JSON channel policy, price per job, timing and offer bounds.
        #[arg(long)]
        terms: PathBuf,
        #[arg(long)]
        expected_revision: u64,
    },
    /// Start a unilateral close of one of this provider's paid channels. The
    /// payer keeps its full response window; the close settles once both
    /// windows have passed.
    CloseChannel {
        /// The channel ID a settlement receipt or job log names.
        channel: hellas_auth::Digest,
    },
}

/// `METER:WINDOW:AMOUNT`, with kebab-case meter and window names.
fn parse_limit(value: &str) -> Result<hellas_authority::model::grant::budget::Limit, String> {
    use hellas_authority::model::grant::budget::{Limit, Meter, Window};
    let [meter, window, amount] = value.split(':').collect::<Vec<_>>()[..] else {
        return Err("a limit is METER:WINDOW:AMOUNT".into());
    };
    let meter = match meter {
        "requests" => Meter::Requests,
        "input-tokens" => Meter::InputTokens,
        "cached-input-tokens" => Meter::CachedInputTokens,
        "cache-write-tokens" => Meter::CacheWriteTokens,
        "output-tokens" => Meter::OutputTokens,
        "device-millis" => Meter::DeviceMillis,
        "usd-micros" => Meter::UsdMicros,
        _ => {
            return Err(
                "meter is requests, input-tokens, cached-input-tokens, cache-write-tokens, output-tokens, device-millis or usd-micros"
                    .into(),
            );
        }
    };
    let window = match window {
        "hour" => Window::Hour,
        "day" => Window::Day,
        "week" => Window::Week,
        "total" => Window::Total,
        _ => return Err("window is hour, day, week or total".into()),
    };
    let amount = amount
        .parse()
        .map_err(|_| "amount is a non-negative integer")?;
    Ok(Limit::new(meter, window, amount))
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    #[test]
    fn paired_nodes_take_precedence_over_the_local_owner() {
        let home = tempfile::tempdir().unwrap();
        let profile = || super::default_profile(home.path());
        let error = profile().unwrap_err().to_string();
        for option in ["pair INVITE", "serve --config", "--profile"] {
            assert!(error.contains(option), "{error}");
        }
        let install = |name: &str| {
            let dir = home.path().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("profile.json");
            std::fs::write(&path, "").unwrap();
            path
        };
        let local = install("provider/startup-profile");
        assert_eq!(profile().unwrap(), local);
        let paired = install("nodes/one");
        assert_eq!(profile().unwrap(), paired);
        install("nodes/two");
        let error = profile().unwrap_err().to_string();
        assert!(error.contains("several paired"), "{error}");
    }

    #[test]
    fn share_needs_a_contact_and_an_output_and_parses_limits() {
        let base = [
            "hellas",
            "share",
            "--to",
            "hellas-contact:x",
            "--out",
            "friend.access",
        ];
        assert!(crate::Cli::try_parse_from(base).is_ok());
        for missing in [2, 4] {
            assert!(
                crate::Cli::try_parse_from(
                    base.iter()
                        .enumerate()
                        .filter_map(
                            |(i, arg)| (!(missing..missing + 2).contains(&i)).then_some(*arg)
                        )
                )
                .is_err()
            );
        }
        assert!(
            crate::Cli::try_parse_from(base.into_iter().chain([
                "--resource",
                "compute",
                "--max-job",
                "15m",
                "--expires",
                "1d",
                "--limit",
                "requests:total:10"
            ]))
            .is_ok()
        );
        assert!(crate::Cli::try_parse_from(["hellas", "admin", "share"]).is_err());
        for value in [
            "requests:100",
            "requests:total:-1",
            "unknown:day:1",
            "requests:month:1",
            "requests:day:1:2",
        ] {
            assert!(super::parse_limit(value).is_err(), "{value}");
        }
        let limit = super::parse_limit("output-tokens:day:1000").unwrap();
        assert_eq!(limit.amount, 1000);
    }
}

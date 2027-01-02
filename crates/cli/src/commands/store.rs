//! Owner content operations over authenticated daemon RPC or a checked local upper.
use crate::commands::CliResult;
use crate::stdio::{line, show};
use anyhow::{Context as _, ensure};
use clap::{Args, Subcommand};
use futures::StreamExt as _;
use hellas_authority::{authenticator::Authenticator, node::SessionKey};
use hellas_private::StoreLocation;
use hellas_rpc::ContentRef;
use hellas_sdk::identity::LocalIdentity;
use hellas_sdk::node_control::profile::ClientProfile;
use hellas_store::content::{self, config::Reconciler, owner_pin as find_pin, *};
use hellas_wire::StreamTransport;
use std::{io::Write as _, net::SocketAddr, path::PathBuf};

#[derive(Args)]
pub struct StoreArgs {
    /// Private Owner credential and independently provisioned daemon trust.
    #[arg(long, global = true)]
    pub profile: Option<PathBuf>,
    /// Local daemon socket. Defaults to `<home>/provider/control.sock`.
    #[arg(
        long,
        global = true,
        requires = "profile",
        conflicts_with = "addresses"
    )]
    pub control_socket: Option<PathBuf>,
    /// Direct addresses for the remote node paired with --profile.
    #[arg(long = "address", global = true, requires = "profile")]
    pub addresses: Vec<SocketAddr>,
    /// [content] for in-process operation; paid-work-owned uppers require daemon RPC.
    #[arg(long, global = true, conflicts_with = "profile")]
    pub content_config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: StoreCommand,
}

#[derive(Subcommand)]
pub enum StoreCommand {
    /// Hash lower files into fastresume records; local only, including while the daemon runs.
    Index {
        /// Files or directories; defaults to configured lower layers.
        paths: Vec<PathBuf>,
        #[arg(long)]
        recheck: bool,
    },
    /// Inspect the object or tree at a pin and optional relative path.
    Stat {
        pin: String,
        #[arg(long, default_value = "")]
        path: String,
    },
    /// Read verified bytes from a pin and optional relative path.
    Read {
        pin: String,
        #[arg(long, default_value = "")]
        path: String,
        #[arg(long, default_value_t = 0)]
        start: u64,
        #[arg(long)]
        end: Option<u64>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Acquire and root a Hub repository or path, HTTPS file, or peer object.
    Acquire {
        source: Locator,
        /// Add a named GC root with the selected visibility policy.
        #[arg(long)]
        pin: Option<String>,
        /// Visibility for newly created roots (default owner). Existing roots retain their policy.
        #[arg(long)]
        policy: Option<PinPolicy>,
        /// Expected ContentId, checked before anything is rooted.
        #[arg(long, requires = "bytes")]
        expect: Option<hellas_rpc::ContentId>,
        /// Exact byte length of the expected object.
        #[arg(long, requires = "expect")]
        bytes: Option<u64>,
    },
    /// Set, enumerate or remove pins with compare-and-swap.
    Pin {
        #[command(subcommand)]
        command: PinCommand,
    },
    /// Collect unpinned upper objects.
    Collect,
}

#[derive(Subcommand)]
pub enum PinCommand {
    Set {
        name: String,
        id: String,
        #[arg(long)]
        bytes: u64,
        #[arg(long)]
        tree: bool,
        /// owner, jobs, granted, public, or channel:ID.
        #[arg(long, default_value = "owner")]
        policy: PinPolicy,
        #[arg(long)]
        expires_ms: Option<u64>,
    },
    Ls {
        #[arg(default_value = "")]
        prefix: String,
    },
    Rm {
        name: String,
    },
}

fn ram() -> Reservations {
    Reservations::ram(hellas_channel::content::DEFAULT_MAX_STAGING_BYTES)
}
fn target(value: Target) -> String {
    let kind = match value {
        Target::Object(_) => "object",
        Target::Tree(_) => "tree",
    };
    format!(
        "{kind}\t{}\t{}",
        value.object().id(),
        value.object().bytes()
    )
}

async fn output(rows: Vec<String>) -> CliResult<()> {
    if !rows.is_empty() {
        show(line(rows.join("\n"))).await?;
    }
    Ok(())
}

pub async fn run(
    args: StoreArgs,
    home: &StoreLocation,
    identity: Option<&LocalIdentity>,
    passkey: Option<&dyn Authenticator>,
    context: &commonware_runtime::tokio::Context,
) -> CliResult<()> {
    if args.profile.is_none() {
        ensure!(
            args.control_socket.is_none() && args.addresses.is_empty(),
            "daemon addressing requires --profile"
        );
        let reconcile = args.content_config.is_some();
        let config = crate::content_configuration::load(args.content_config)?;
        if let StoreCommand::Index { paths, recheck } = args.command {
            return index(&config, home, paths, recheck).await;
        }
        let store = config.open(home, ram(), true).await.context(
            "opening the local upper; use --profile for an authenticated daemon connection",
        )?;
        let result = async {
            store.finish_recovery().await?;
            if config.uses_peers()
                || matches!(
                    &args.command,
                    StoreCommand::Acquire {
                        source: Locator::Hellas { .. },
                        ..
                    }
                )
            {
                crate::content_configuration::enable_peers(&store).await?;
            }
            // Only an explicit file declares a desired set; a bare owner
            // command must not treat absent configuration as deleting config/*.
            if reconcile {
                Reconciler::new(config.clone())?
                    .apply(&store, config)
                    .await?;
            }
            execute(&store, args.command).await
        }
        .await;
        store.close().await;
        return output(result?).await;
    }
    ensure!(
        !matches!(args.command, StoreCommand::Index { .. }),
        "store index is local only; use --content-config rather than --profile"
    );
    let identity = identity.context("daemon operations require the holding device identity")?;
    let path = args.profile.as_deref().unwrap();
    let pinned = ClientProfile::remote_node(path)?;
    let profile = ClientProfile::load(path)?;
    let key = passkey.map_or(SessionKey::Node(&identity.node_key), SessionKey::Passkey);
    if let Some((node, mut addresses)) = pinned {
        addresses.extend(args.addresses);
        ensure!(
            args.control_socket.is_none(),
            "a paired remote profile cannot use --control-socket"
        );
        let (endpoint, client, _) = crate::commands::admin::connect_remote(
            identity, node, addresses, &profile, key, context,
        )
        .await?;
        let result = remote(client.transport().clone(), args.command).await;
        endpoint.close().await;
        result
    } else {
        ensure!(
            args.addresses.is_empty(),
            "--address requires a profile paired with a remote node"
        );
        let (client, _) =
            crate::commands::admin::connect_local(profile, args.control_socket, home, key, context)
                .await?;
        // A failed connection or authentication never falls back to local Owner.
        remote(client.transport().clone(), args.command).await
    }
}

async fn remote<T>(transport: T, command: StoreCommand) -> CliResult<()>
where
    T: StreamTransport + Clone + Send + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
    T::Stream: Send + 'static,
{
    output(execute(&RemoteStore::new(transport, ram()), command).await?).await
}

async fn execute<S: ContentStore>(store: &S, command: StoreCommand) -> CliResult<Vec<String>> {
    // Only reads stream while the store is open. Keep one chunk or page in
    // flight and listen for Ctrl-C throughout, including between writes.
    let streaming = matches!(
        command,
        StoreCommand::Read { .. }
            | StoreCommand::Pin {
                command: PinCommand::Ls { .. }
            }
    );
    tokio::select! {
        result = perform(store, command) => result,
        _ = tokio::signal::ctrl_c(), if streaming => anyhow::bail!("store output interrupted"),
    }
}

async fn perform<S: ContentStore>(store: &S, command: StoreCommand) -> CliResult<Vec<String>> {
    let mut rows = Vec::new();
    match command {
        StoreCommand::Index { .. } => unreachable!("index handled before connection"),
        StoreCommand::Stat { pin, path } => {
            let at = Path::new(PinName::new(pin)?, path)?;
            rows.push(target(
                store
                    .stat(&Scope::Owner, &at)
                    .await?
                    .context("content not found")?
                    .target,
            ));
        }
        StoreCommand::Read {
            pin,
            path,
            start,
            end,
            out,
        } => {
            let at = Path::new(PinName::new(pin)?, path)?;
            let object = store
                .stat(&Scope::Owner, &at)
                .await?
                .context("content not found")?
                .target
                .object();
            let mut reader = store
                .read(&Scope::Owner, &at, start..end.unwrap_or(object.bytes()))
                .await?;
            let mut file = out.map(std::fs::File::create).transpose()?;
            while let Some(chunk) = reader.bytes.next().await {
                let chunk = chunk?;
                if let Some(file) = &mut file {
                    file.write_all(&chunk)?;
                } else {
                    show(Box::new(move || {
                        let mut out = std::io::stdout().lock();
                        out.write_all(&chunk)?;
                        Ok(out.flush()?)
                    }))
                    .await?;
                }
            }
        }
        StoreCommand::Acquire {
            source,
            pin,
            policy: selected,
            expect,
            bytes,
        } => {
            let expect = expect
                .zip(bytes)
                .map(|(id, bytes)| ContentRef::new(id, bytes));
            let alias = pin.map(PinName::new).transpose()?;
            let roots = Roots {
                policy: selected,
                alias: alias.clone(),
            };
            let acquired = store.acquire(&Scope::Owner, source, expect, roots).await?;
            if let Some(commit) = acquired.commit {
                rows.push(format!("commit\t{commit}"));
            }
            rows.push(target(acquired.target));
            rows.push(format!("root\t{}", acquired.root.as_str()));
            if let Some(hub) = &acquired.hub_alias {
                rows.push(format!("root\t{}", hub.as_str()));
            }
            if let Some(alias) = alias.filter(|alias| {
                alias != &acquired.root && Some(alias) != acquired.hub_alias.as_ref()
            }) {
                rows.push(format!("root\t{}", alias.as_str()));
            }
        }
        StoreCommand::Pin { command } => match command {
            PinCommand::Set {
                name,
                id,
                bytes,
                tree,
                policy: selected,
                expires_ms,
            } => {
                ensure!(
                    !name.starts_with("config/"),
                    "config/ pins belong to content configuration"
                );
                let name = PinName::new(name)?;
                let object = ContentRef::new(id.parse()?, bytes);
                let value = PinValue {
                    target: if tree {
                        Target::Tree(object)
                    } else {
                        Target::Object(object)
                    },
                    policy: selected,
                    expires: expires_ms.map(hellas_auth::authority::UnixMillis),
                };
                let previous = find_pin(store, &name).await?;
                store
                    .set_pin(&Scope::Owner, &name, previous.as_ref(), Some(value))
                    .await?;
            }
            PinCommand::Rm { name } => {
                let name = PinName::new(name)?;
                let previous = find_pin(store, &name).await?.context("pin not found")?;
                store
                    .set_pin(&Scope::Owner, &name, Some(&previous), None)
                    .await?;
            }
            PinCommand::Ls { prefix } => {
                let mut cursor = Cursor::default();
                loop {
                    let page = store.pins(&Scope::Owner, &prefix, cursor).await?;
                    for (name, value) in page.pins {
                        rows.push(format!(
                            "{}\t{}\t{}\t{:?}\t{:?}",
                            name.as_str(),
                            value.target.object().id(),
                            value.target.object().bytes(),
                            value.policy,
                            value.expires
                        ));
                    }
                    if !rows.is_empty() {
                        show(line(rows.join("\n"))).await?;
                        rows.clear();
                    }
                    match page.next {
                        Some(next) => cursor = next,
                        None => break,
                    }
                }
            }
        },
        StoreCommand::Collect => {
            let result = store.collect(&Scope::Owner).await?;
            rows.push(format!(
                "objects\t{}\nbytes\t{}",
                result.objects, result.bytes
            ));
        }
    }
    Ok(rows)
}

async fn index(
    config: &content::config::Config,
    home: &StoreLocation,
    paths: Vec<PathBuf>,
    recheck: bool,
) -> CliResult<()> {
    let config = config.clone();
    let upper = config.upper(home);
    tokio::task::spawn_blocking(move || -> CliResult<()> {
        hellas_private::create_dir_all_durable(&upper)?;
        let path = upper.join("fastresume.bin");
        let records = hellas_store::fastresume::Records::default();
        let _ = records.load(&path);
        let paths = if paths.is_empty() {
            config.lower
        } else {
            paths
        };
        ensure!(
            !paths.is_empty(),
            "store index requires paths or configured lower layers"
        );
        let pool = ram();
        hellas_store::fastresume::walk_lower(&paths, |path| {
            let indexed = records.index_file(path, &pool, recheck)?;
            println!("{}\t{}\t{}", indexed.id, indexed.len, path.display());
            Ok(())
        })?;
        let saved = records.save(&upper.join("fastresume.bin"))?;
        crate::stdio::note(format!("indexed {saved} file identities"));
        Ok(())
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;
    use std::path::Path as FsPath;

    fn args(config: &FsPath, command: StoreCommand) -> StoreArgs {
        StoreArgs {
            profile: None,
            control_socket: None,
            addresses: vec![],
            content_config: Some(config.into()),
            command,
        }
    }
    #[tokio::test]
    async fn local_index_and_commands_share_the_verified_store_and_paid_ownership_refuses_fallback()
    {
        let root = tempfile::tempdir().unwrap();
        let home = StoreLocation::for_test(root.path());
        let lower = root.path().join("lower");
        std::fs::create_dir(&lower).unwrap();
        let body = b"ordinary indexed weights";
        let object = ContentRef::for_bytes(body);
        std::fs::write(lower.join("weights"), body).unwrap();
        let config = root.path().join("content.toml");
        std::fs::write(&config, format!("[content]\nupper = 'upper'\nlower = ['lower']\nindex = 'require'\n[content.pins]\n'config/weights' = {{ expect = '{}', bytes = {} }}\n", object.id(), object.bytes())).unwrap();
        run(
            args(
                &config,
                StoreCommand::Index {
                    paths: vec![],
                    recheck: false,
                },
            ),
            &home,
            None,
            None,
            &hellas_channel::test_support::context(),
        )
        .await
        .unwrap();
        assert!(
            !root.path().join("upper/content.sqlite").exists(),
            "local indexing does not open or clean the upper"
        );
        run(
            args(
                &config,
                StoreCommand::Stat {
                    pin: "config/weights".into(),
                    path: String::new(),
                },
            ),
            &home,
            None,
            None,
            &hellas_channel::test_support::context(),
        )
        .await
        .unwrap();
        let out = root.path().join("slice");
        run(
            args(
                &config,
                StoreCommand::Read {
                    pin: "config/weights".into(),
                    path: String::new(),
                    start: 2,
                    end: Some(9),
                    out: Some(out.clone()),
                },
            ),
            &home,
            None,
            None,
            &hellas_channel::test_support::context(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), &body[2..9]);
        run(
            args(
                &config,
                StoreCommand::Pin {
                    command: PinCommand::Set {
                        name: "alias".into(),
                        id: object.id().to_string(),
                        bytes: object.bytes(),
                        tree: false,
                        policy: PinPolicy::Owner,
                        expires_ms: None,
                    },
                },
            ),
            &home,
            None,
            None,
            &hellas_channel::test_support::context(),
        )
        .await
        .unwrap();
        run(
            args(
                &config,
                StoreCommand::Pin {
                    command: PinCommand::Rm {
                        name: "alias".into(),
                    },
                },
            ),
            &home,
            None,
            None,
            &hellas_channel::test_support::context(),
        )
        .await
        .unwrap();
        run(
            args(&config, StoreCommand::Collect),
            &home,
            None,
            None,
            &hellas_channel::test_support::context(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(lower.join("weights")).unwrap(), body);
        let node = DiskStore::open(
            home.child("upper"),
            vec![lower],
            IndexMode::Require,
            None,
            ram(),
            false,
        )
        .await
        .unwrap();
        let scope = node
            .open_work(
                JobId {
                    channel: hellas_auth::Digest::hash(b"paid channel"),
                    id: hellas_auth::Digest::hash(b"paid work"),
                },
                vec![],
                0,
            )
            .await
            .unwrap();
        node.end_work(&scope).await.unwrap();
        node.close().await;
        drop(node);
        let refused = root.path().join("must-not-exist");
        let error = run(
            args(
                &config,
                StoreCommand::Read {
                    pin: "config/weights".into(),
                    path: String::new(),
                    start: 0,
                    end: None,
                    out: Some(refused.clone()),
                },
            ),
            &home,
            None,
            None,
            &hellas_channel::test_support::context(),
        )
        .await
        .unwrap_err();
        assert!(error.chain().any(|error| {
            error
                .to_string()
                .contains("run the command against the daemon")
        }));
        assert!(!refused.exists());
    }

    #[test]
    fn acquire_parses_sources_and_rejects_malformed_locators() {
        for (source, revision, path) in [
            ("hf://org/repo", "main", None),
            (
                "hf://org/repo@release%2F1/dir/file",
                "release/1",
                Some("dir/file"),
            ),
            ("hf://org/repo/file", "main", Some("file")),
            ("https://huggingface.co/org/repo", "main", None),
            ("https://huggingface.co/org/repo/tree/tag", "tag", None),
            (
                "https://huggingface.co/org/repo/tree/tag/dir",
                "tag",
                Some("dir"),
            ),
            (
                "https://huggingface.co/org/repo/resolve/tag/dir/a%20b",
                "tag",
                Some("dir/a b"),
            ),
            (
                "https://huggingface.co/org/repo/blob/tag/file?download=true",
                "tag",
                Some("file"),
            ),
        ] {
            let cli = crate::Cli::try_parse_from(["hellas", "store", "acquire", source]).unwrap();
            let crate::Commands::Store(StoreArgs {
                command:
                    StoreCommand::Acquire {
                        source: Locator::Hub(reference),
                        pin: None,
                        ..
                    },
                ..
            }) = cli.command
            else {
                panic!("expected Hub acquisition for {source}");
            };
            assert_eq!(reference.repo.id, "org/repo");
            assert_eq!(reference.repo.revision, revision);
            assert_eq!(reference.selector.as_deref(), path);
        }
        let node = iroh::SecretKey::from_bytes(&[9; 32]).public();
        for source in [
            "https://example.org/file",
            &format!(
                "hellas://{}?seed={node}",
                ContentRef::for_bytes(b"peer").id()
            ),
        ] {
            assert!(crate::Cli::try_parse_from(["hellas", "store", "acquire", source]).is_ok());
        }
        for (source, message) in [
            ("hf://huggingface.co/org/repo", "omit huggingface.co/"),
            ("hf://org", "expected hf://ORG/REPO"),
            ("hf://org/repo@", "invalid repository or revision"),
            ("hf://org/repo@main/../file", "invalid file path"),
            (
                "https://huggingface.co/org/repo/blob/tag",
                "missing file path",
            ),
            (
                "https://huggingface.co/org/repo//mistyped/file",
                "expected /tree/REF",
            ),
            ("http://example.org/file", "HTTPS source URL"),
            ("peer://not-a-node", "HTTPS source URL"),
        ] {
            let error = crate::Cli::try_parse_from(["hellas", "store", "acquire", source])
                .err()
                .expect("malformed source parsed");
            assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
            assert!(error.to_string().contains(message), "{source}: {error}");
        }
    }

    #[test]
    fn store_surface_has_only_scoped_operations_and_explicit_daemon_credentials() {
        for command in [
            vec!["stat", "weights"],
            vec!["read", "weights"],
            vec!["collect"],
            vec!["pin", "ls"],
            vec![
                "acquire",
                "hf://org/repo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--pin",
                "weights",
            ],
        ] {
            let args = ["hellas", "store"].into_iter().chain(command);
            assert!(crate::Cli::try_parse_from(args).is_ok());
        }
        assert!(
            crate::Cli::try_parse_from([
                "hellas",
                "store",
                "--control-socket",
                "daemon",
                "collect"
            ])
            .is_err()
        );
    }
}

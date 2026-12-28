use crate::domain::{
    PublicKey, Scheme, SettlementKey, ThresholdPolynomial, ThresholdShare, ThresholdVariant,
};
use crate::{
    ActivityReporter, ApplicationConfig, ConsensusInfo, LightClientRpcState,
    config::{
        Config, ConfigError, Genesis, GenesisEntry, GenesisValidator, PeerEntry, ValidatorConfig,
        encode_private_key, encode_threshold_polynomial, encode_threshold_share,
        parse_genesis_settlement_key,
    },
    relay::{authenticated_relay_request, serve_light_client_relay},
    rpc::LocalLightClient,
    spawn_light_client_server,
};
use commonware_broadcast::buffered;
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::{
    Application as ConsensusApplication,
    simplex::marshal::{
        ancestry::Ancestry,
        resolver::p2p as marshal_resolver,
        standard::{Deferred, Standard},
    },
    simplex::{self, ForwardPolicy, elector::RoundRobin},
    types::{Epoch, FixedEpocher, ViewDelta},
};
use commonware_cryptography::bls12381::dkg::feldman_desmedt::deal;
use commonware_cryptography::{Blake3, ChaCha20Poly1305, bls12381::primitives::sharing::Mode};
use commonware_cryptography::{Digestible as _, Signer, ed25519};
use commonware_glue::stateful::{
    SyncPlan,
    db::p2p as qmdb_resolver,
    probe::{Config as ProbeConfig, Probe},
};
use commonware_p2p::{AddressableManager, authenticated::lookup};
use commonware_parallel::Sequential;
use commonware_runtime::telemetry::metrics::raw::Gauge;
use commonware_runtime::{Clock, Handle, Metrics, Quota, Runner, Spawner, Supervisor as _, tokio};
use commonware_storage::mmr;
use commonware_stream::{
    Entry as _,
    cups::{self, Cups},
    sake::{self, Identity, Sake},
};
use commonware_utils::{N3f1, NZU64, SystemTimeExt, ordered::Set};
use futures::{FutureExt, StreamExt};
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::io;
use std::sync::atomic::AtomicI64;
use std::time::Duration;
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::PathBuf,
};
use thiserror::Error;
use tokio_util::task::{TaskTracker, task_tracker::TaskTrackerToken};
use tracing::{info, warn};

const MAX_MESSAGE_SIZE: u32 = 1024 * 1024;
const CHANNEL_BACKLOG: usize = 1024;
/// How long a validator with empty state waits for peers to offer a floor.
const PROBE_WAIT: Duration = Duration::from_secs(30);
/// How long the floor probe waits for f + 1 replies before asking again.
const PROBE_RETRY: Duration = Duration::from_secs(2);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
/// The first wait before redialling a relay that failed or disconnected.
const RELAY_RETRY_MIN: Duration = Duration::from_secs(1);
/// Redials back off to the chain's shared reconnect cap.
const RELAY_RETRY_MAX: Duration =
    Duration::from_millis(crate::node::replication::MAX_RETRY_DELAY_MS);
/// A relay connection that lasted this long was healthy: losing it restarts
/// the backoff at its minimum.
const RELAY_HEALTHY: Duration = Duration::from_secs(60);

fn random_private_key() -> ed25519::PrivateKey {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    ed25519::PrivateKey::decode(commonware_codec::Copying(raw.as_slice()))
        .expect("decoding 32 random bytes as an ed25519 private key should always succeed")
}

fn deal_threshold_shares(
    seed: Option<u64>,
    participants: Set<PublicKey>,
) -> Result<
    (
        ThresholdPolynomial,
        commonware_utils::ordered::Map<PublicKey, ThresholdShare>,
    ),
    ValidatorError,
> {
    let dealt = match seed {
        Some(seed) => {
            let mut rng = StdRng::seed_from_u64(seed ^ 0x4845_4c4c_4153_424c);
            deal::<ThresholdVariant, _, N3f1>(&mut rng, Mode::NonZeroCounter, participants)
        }
        None => {
            let mut rng: StdRng = rand::make_rng();
            deal::<ThresholdVariant, _, N3f1>(&mut rng, Mode::NonZeroCounter, participants)
        }
    }
    .map_err(|e| ValidatorError::InvalidSetup(format!("failed to deal threshold shares: {e}")))?;

    let (output, shares) = dealt;
    Ok((output.public().clone(), shares))
}

#[derive(Debug, Error)]
pub enum ValidatorError {
    #[error("invalid setup args: {0}")]
    InvalidSetup(String),
    #[error("failed to serialize config")]
    SerializeConfig(#[from] toml::ser::Error),
    #[error("failed to read config file")]
    ReadConfig(#[from] io::Error),
    #[error("failed to parse config file")]
    ParseConfig(#[from] toml::de::Error),
    #[error("failed to parse genesis JSON")]
    ParseGenesis(#[from] serde_json::Error),
    #[error("invalid validator configuration")]
    Config(#[from] ConfigError),
    #[error("invalid listen address")]
    InvalidListenAddress(#[from] std::net::AddrParseError),
    #[error("failed to build consensus scheme: {0}")]
    Scheme(String),
    #[error("storage directory is not valid UTF-8: {0}")]
    NonUtf8StorageDirectory(PathBuf),
    #[error("failed to bind light-client server at {addr}: {source}")]
    LightClientBind { addr: SocketAddr, source: io::Error },
    #[error("invalid relay configuration")]
    Relay(#[from] crate::relay::RelayConnectError),
}

#[derive(Debug)]
pub enum Command {
    ExportTrust {
        config: PathBuf,
        genesis: PathBuf,
    },
    GenerateNetwork {
        network_id: String,
        validators: u32,
        labels: Vec<String>,
        addresses: Vec<String>,
        start_port: u16,
        metrics_base_port: u16,
        relay_urls: Vec<String>,
        genesis_allocations: Vec<String>,
        treasury_balance: Option<u64>,
        output_dir: PathBuf,
    },
    Config {
        network_id: Option<String>,
        validators: u32,
        validator: u32,
        start_port: u16,
        seed: Option<u64>,
        addresses: Option<Vec<String>>,
        relay_urls: Vec<String>,
        metrics_port: Option<u16>,
        metrics_bind_address: std::net::IpAddr,
        light_client_bind: Option<SocketAddr>,
        chain_sync_bind: Option<SocketAddr>,
        archive_blocks: Option<NonZeroU64>,
        genesis: Option<PathBuf>,
        genesis_out: Option<PathBuf>,
        genesis_allocations: Vec<String>,
    },
    Run {
        config: PathBuf,
        profile: hellas_genesis::ChainProfile,
        home: hellas_private::StoreLocation,
    },
    CheckConfig {
        config: PathBuf,
        profile: hellas_genesis::ChainProfile,
    },
}

pub fn run_command(command: Command) -> Result<(), ValidatorError> {
    match command {
        Command::ExportTrust { config, genesis } => {
            let config: ValidatorConfig = toml::from_str(&std::fs::read_to_string(config)?)?;
            let trust = export_trust(&config, &std::fs::read(genesis)?)?;
            println!("{}", serde_json::to_string_pretty(&trust)?);
            Ok(())
        }
        Command::GenerateNetwork {
            network_id,
            validators,
            labels,
            addresses,
            start_port,
            metrics_base_port,
            relay_urls,
            genesis_allocations,
            treasury_balance,
            output_dir,
        } => generate_network(GenerateNetworkArgs {
            network_id,
            validators,
            labels,
            addresses,
            start_port,
            metrics_base_port,
            relay_urls,
            genesis_allocations,
            treasury_balance,
            output_dir,
        }),
        Command::Config {
            network_id,
            validators,
            validator,
            start_port,
            seed,
            addresses,
            relay_urls,
            metrics_port,
            metrics_bind_address,
            light_client_bind,
            chain_sync_bind,
            archive_blocks,
            genesis,
            genesis_out,
            genesis_allocations,
        } => setup(SetupArgs {
            network_id,
            validators,
            validator,
            start_port,
            seed,
            addresses,
            relay_urls,
            metrics_port,
            metrics_bind_address,
            light_client_bind,
            chain_sync_bind,
            archive_blocks,
            genesis,
            genesis_out,
            genesis_allocations,
        }),
        Command::Run {
            config,
            profile,
            home,
        } => run(config, profile, home),
        Command::CheckConfig { config, profile } => check_config(config, profile),
    }
}

struct SetupArgs {
    network_id: Option<String>,
    validators: u32,
    validator: u32,
    start_port: u16,
    seed: Option<u64>,
    addresses: Option<Vec<String>>,
    relay_urls: Vec<String>,
    metrics_port: Option<u16>,
    metrics_bind_address: std::net::IpAddr,
    light_client_bind: Option<SocketAddr>,
    chain_sync_bind: Option<SocketAddr>,
    archive_blocks: Option<NonZeroU64>,
    genesis: Option<PathBuf>,
    genesis_out: Option<PathBuf>,
    genesis_allocations: Vec<String>,
}

struct GenerateNetworkArgs {
    network_id: String,
    validators: u32,
    labels: Vec<String>,
    addresses: Vec<String>,
    start_port: u16,
    metrics_base_port: u16,
    relay_urls: Vec<String>,
    genesis_allocations: Vec<String>,
    treasury_balance: Option<u64>,
    output_dir: PathBuf,
}

fn generate_network(args: GenerateNetworkArgs) -> Result<(), ValidatorError> {
    let GenerateNetworkArgs {
        network_id,
        validators,
        labels,
        addresses,
        start_port,
        metrics_base_port,
        relay_urls,
        genesis_allocations,
        treasury_balance,
        output_dir,
    } = args;

    if validators == 0 {
        return Err(ValidatorError::InvalidSetup(
            "need at least one validator".to_string(),
        ));
    }
    let validator_count = validators as usize;
    if labels.len() != validator_count {
        return Err(ValidatorError::InvalidSetup(format!(
            "--labels must have exactly {validators} entries, got {}",
            labels.len(),
        )));
    }
    if addresses.len() != validator_count {
        return Err(ValidatorError::InvalidSetup(format!(
            "--addresses must have exactly {validators} entries, got {}",
            addresses.len(),
        )));
    }
    let last_p2p_offset = u16::try_from(validator_count.saturating_sub(1))
        .map_err(|_| ValidatorError::InvalidSetup("too many validators".to_string()))?;
    start_port
        .checked_add(last_p2p_offset)
        .ok_or_else(|| ValidatorError::InvalidSetup("P2P port range overflow".to_string()))?;
    metrics_base_port
        .checked_add(last_p2p_offset)
        .ok_or_else(|| ValidatorError::InvalidSetup("metrics port range overflow".to_string()))?;

    let keys = (0..validators)
        .map(|_| random_private_key())
        .collect::<Vec<_>>();
    let participants = Set::try_from(
        keys.iter()
            .map(|key| key.public_key())
            .collect::<Vec<PublicKey>>(),
    )
    .map_err(|_| {
        ValidatorError::InvalidSetup("generated duplicate validator identity keys".to_string())
    })?;
    let (threshold_polynomial, threshold_shares) = deal_threshold_shares(None, participants)?;

    let mut allocations = genesis_allocations
        .iter()
        .map(|raw| parse_genesis_allocation(raw))
        .collect::<Result<Vec<_>, _>>()?;
    // The treasury is a software passkey: a P-256 scalar whose
    // compressed point owns the allocation.
    let treasury_key = treasury_balance.map(|balance| {
        let (scalar, passkey) = loop {
            let mut raw = [0u8; 32];
            rand::rng().fill_bytes(&mut raw);
            if let Ok(passkey) = hellas_kernel::SoftPasskey::from_secret_scalar(raw) {
                break (raw, passkey);
            }
        };
        allocations.push(GenesisEntry {
            address: SettlementKey::from(passkey.party_key()).to_string(),
            balance,
        });
        scalar
    });
    let genesis = Genesis {
        schema_version: crate::genesis::GENESIS_SCHEMA_VERSION,
        network_id,
        validators: keys
            .iter()
            .zip(labels)
            .map(|(key, label)| GenesisValidator {
                public_key: hex::encode(key.public_key().encode()),
                label,
            })
            .collect(),
        allocations,
    };
    genesis.validate().map_err(ConfigError::from)?;

    std::fs::create_dir(&output_dir)?;
    let mut genesis_json = serde_json::to_vec_pretty(&genesis)?;
    genesis_json.push(b'\n');
    std::fs::write(output_dir.join("genesis.json"), genesis_json)?;
    if let Some(treasury_key) = treasury_key {
        let path = output_dir.join("treasury.key");
        hellas_private::write_secret_file(&path, ".tmp", &treasury_key)?;
    }

    for (index, my_key) in keys.iter().enumerate() {
        let my_public_key = my_key.public_key();
        let my_threshold_share = threshold_shares.get_value(&my_public_key).ok_or_else(|| {
            ValidatorError::InvalidSetup(
                "missing threshold share for generated validator".to_string(),
            )
        })?;
        let peers = keys
            .iter()
            .enumerate()
            .filter(|(peer_index, _)| *peer_index != index)
            .map(|(peer_index, key)| PeerEntry {
                public_key: hex::encode(key.public_key().encode()),
                address: format!(
                    "{}:{}",
                    addresses[peer_index],
                    start_port + peer_index as u16
                ),
            })
            .collect();
        let config = ValidatorConfig {
            private_key: encode_private_key(my_key),
            threshold_share: encode_threshold_share(my_threshold_share),
            threshold_polynomial: encode_threshold_polynomial(&threshold_polynomial),
            listen_port: start_port + index as u16,
            metrics_port: Some(metrics_base_port + index as u16),
            metrics_bind_address: std::net::Ipv4Addr::LOCALHOST.into(),
            light_client_bind: None,
            chain_sync_bind: None,
            archive_blocks: None,
            relay_urls: relay_urls.clone(),
            peers,
        };
        let rendered = toml::to_string_pretty(&config)?;
        let path = output_dir.join(format!("validator-{index}.toml"));
        hellas_private::write_secret_file(&path, ".tmp", rendered.as_bytes())?;
    }

    println!("{}", output_dir.join("genesis.json").display());
    Ok(())
}

fn setup(args: SetupArgs) -> Result<(), ValidatorError> {
    let SetupArgs {
        network_id,
        validators,
        validator,
        start_port,
        seed,
        addresses,
        relay_urls,
        metrics_port,
        metrics_bind_address,
        light_client_bind,
        chain_sync_bind,
        archive_blocks,
        genesis,
        genesis_out,
        genesis_allocations,
    } = args;

    if validators == 0 {
        return Err(ValidatorError::InvalidSetup(
            "need at least one validator".to_string(),
        ));
    }
    if validator >= validators {
        return Err(ValidatorError::InvalidSetup(
            "validator index must be less than validators".to_string(),
        ));
    }
    if let Some(ref addrs) = addresses
        && addrs.len() != validators as usize
    {
        return Err(ValidatorError::InvalidSetup(format!(
            "--addresses must have exactly {validators} entries (one per validator), got {}",
            addrs.len(),
        )));
    }

    if seed.is_some() {
        eprintln!(
            "WARNING: --seed makes every validator key and threshold share PREDICTABLE.\n\
             WARNING: Anyone who knows or guesses the seed can sign as the whole committee.\n\
             WARNING: Use --seed only for tests and local development, never on a network with real value."
        );
    } else {
        eprintln!(
            "warning: generating cryptographically random keys without --seed; configs will not be reproducible"
        );
    }
    let keys: Vec<ed25519::PrivateKey> = (0..validators)
        .map(|i| match seed {
            Some(s) => ed25519::PrivateKey::from_seed(s + i as u64),
            None => random_private_key(),
        })
        .collect();
    let threshold_participants = Set::try_from(
        keys.iter()
            .map(|key| key.public_key())
            .collect::<Vec<PublicKey>>(),
    )
    .map_err(|_| {
        ValidatorError::InvalidSetup("generated duplicate validator identity keys".to_string())
    })?;
    let (threshold_polynomial, threshold_shares) =
        deal_threshold_shares(seed, threshold_participants)?;

    let my_key = &keys[validator as usize];
    let my_public_key = my_key.public_key();
    let my_threshold_share = threshold_shares.get_value(&my_public_key).ok_or_else(|| {
        ValidatorError::InvalidSetup("missing threshold share for generated validator".to_string())
    })?;
    let peers: Vec<PeerEntry> = keys
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != validator as usize)
        .map(|(i, k)| {
            let host = addresses
                .as_ref()
                .map(|a| a[i].as_str())
                .unwrap_or("127.0.0.1");
            PeerEntry {
                public_key: hex::encode(k.public_key().encode()),
                address: format!("{}:{}", host, start_port + i as u16),
            }
        })
        .collect();
    let generated_validators = keys
        .iter()
        .enumerate()
        .map(|(index, key)| GenesisValidator {
            public_key: hex::encode(key.public_key().encode()),
            label: format!("validator-{index}"),
        })
        .collect::<Vec<_>>();
    let genesis = match genesis {
        Some(path) => {
            if !genesis_allocations.is_empty() {
                return Err(ValidatorError::InvalidSetup(
                    "--genesis cannot be combined with --genesis-allocation".to_string(),
                ));
            }
            let bytes = std::fs::read(&path)?;
            let genesis: Genesis = serde_json::from_slice(&bytes)?;
            genesis.validate().map_err(ConfigError::from)?;
            if genesis.validators != generated_validators {
                return Err(ValidatorError::InvalidSetup(format!(
                    "validator identities generated by --seed do not match genesis {}",
                    path.display(),
                )));
            }
            genesis
        }
        None => Genesis {
            schema_version: crate::genesis::GENESIS_SCHEMA_VERSION,
            network_id: network_id
                .unwrap_or_else(|| crate::genesis::Chain::default().network().id.to_string()),
            validators: generated_validators,
            allocations: genesis_allocations
                .iter()
                .map(|raw| parse_genesis_allocation(raw))
                .collect::<Result<Vec<_>, _>>()?,
        },
    };

    let config = ValidatorConfig {
        private_key: encode_private_key(my_key),
        threshold_share: encode_threshold_share(my_threshold_share),
        threshold_polynomial: encode_threshold_polynomial(&threshold_polynomial),
        listen_port: start_port + validator as u16,
        metrics_port: Some(metrics_port.unwrap_or(9090 + validator as u16)),
        metrics_bind_address,
        light_client_bind,
        chain_sync_bind,
        archive_blocks,
        relay_urls,
        peers,
    };
    config.validate_genesis(&genesis)?;
    config.genesis_allocations(&genesis)?;

    if let Some(path) = genesis_out {
        let mut bytes = serde_json::to_vec_pretty(&genesis)?;
        bytes.push(b'\n');
        hellas_private::write_atomically(&path, ".tmp", &bytes)?;
    }

    let rendered = toml::to_string_pretty(&config)?;
    println!("{rendered}");
    Ok(())
}

fn parse_genesis_allocation(raw: &str) -> Result<GenesisEntry, ValidatorError> {
    let (address, balance) = raw.rsplit_once(':').ok_or_else(|| {
        ValidatorError::InvalidSetup(
            "genesis allocation must have the form address:balance".to_string(),
        )
    })?;
    let address = parse_genesis_settlement_key(address)
        .map_err(|err| ValidatorError::InvalidSetup(err.to_string()))?;
    let balance = balance.parse::<u64>().map_err(|err| {
        ValidatorError::InvalidSetup(format!("invalid genesis allocation balance: {err}"))
    })?;
    Ok(GenesisEntry {
        address: address.to_string(),
        balance,
    })
}

#[cfg(test)]
mod genesis_allocation_tests {
    use super::*;
    use crate::domain::SettlementKey;

    #[test]
    fn shipped_devnet_payload_matches_genesis() {
        crate::execution::test_support::run_qmdb(|runtime| async move {
            let profile = hellas_genesis::ChainProfile::known(hellas_genesis::Chain::Devnet);
            let genesis = profile.genesis();
            let leader = genesis
                .validators
                .iter()
                .map(|validator| {
                    PublicKey::decode(bytes::Bytes::from(
                        hex::decode(&validator.public_key).unwrap(),
                    ))
                    .unwrap()
                })
                .min()
                .unwrap();
            let app = crate::Application::new(
                runtime.child("shipped_genesis"),
                crate::domain::network_id(genesis).unwrap(),
                crate::genesis_digest(genesis),
                leader,
                crate::config::genesis_allocations(genesis).unwrap(),
                "chain",
                ApplicationConfig::default(),
            )
            .await;
            assert_eq!(
                hex::encode(app.genesis_block().digest()),
                hellas_genesis::HELLAS_DEVNET_GENESIS_PAYLOAD.trim(),
            );
        });
    }

    #[test]
    fn generated_network_exports_public_trust_bound_to_exact_genesis() {
        use commonware_cryptography::{Hasher as _, Sha256};
        let directory = tempfile::tempdir().unwrap();
        let output_dir = directory.path().join("network");
        generate_network(GenerateNetworkArgs {
            network_id: "test-network".into(),
            validators: 1,
            labels: vec!["demo".into()],
            addresses: vec!["127.0.0.1".into()],
            start_port: 3000,
            metrics_base_port: 9090,
            relay_urls: vec![],
            genesis_allocations: vec![],
            treasury_balance: Some(100),
            output_dir: output_dir.clone(),
        })
        .unwrap();
        for name in ["treasury.key", "validator-0.toml"] {
            let file = hellas_private::open_nofollow(&output_dir.join(name)).unwrap();
            assert!(hellas_private::is_private(&file).unwrap(), "{name}");
        }
        let config: ValidatorConfig =
            toml::from_str(&std::fs::read_to_string(output_dir.join("validator-0.toml")).unwrap())
                .unwrap();
        let document = std::fs::read(output_dir.join("genesis.json")).unwrap();
        let trust = export_trust(&config, &document).unwrap();
        assert_eq!(
            trust.genesis_sha256,
            hex::encode(Sha256::hash(&[&document]))
        );
        assert_eq!(trust.epochs[0].threshold_identity.len(), 96);
        assert!(crate::proof_verify::ProofVerifier::with_genesis(trust.clone(), &document).is_ok());
        let public = serde_json::to_string(&trust).unwrap();
        assert!(!public.contains(&config.private_key));
        assert!(!public.contains(&config.threshold_share));
        let mut changed = document.clone();
        changed.push(b'\n');
        assert_ne!(
            trust.genesis_sha256,
            export_trust(&config, &changed).unwrap().genesis_sha256
        );
        let mut wrong: Genesis = serde_json::from_slice(&document).unwrap();
        wrong.validators[0].public_key = "00".into();
        assert!(export_trust(&config, &serde_json::to_vec(&wrong).unwrap()).is_err());
    }

    #[test]
    fn rejects_settlement_key_valid_on_neither_curve() {
        let key = SettlementKey::from_bytes([0xa5; SettlementKey::LENGTH]);
        let err = match parse_genesis_allocation(&format!("{key}:10")) {
            Ok(_) => panic!("invalid genesis owner was accepted"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            ValidatorError::InvalidSetup(message)
                if message.contains(&key.to_string())
                    && message.contains("P-256")
                    && message.contains("secp256k1")
        ));
    }

    #[test]
    fn accepts_p256_settlement_key() {
        let passkey = hellas_kernel::SoftPasskey::from_secret_scalar([11; 32]).expect("scalar");
        let key = SettlementKey::from(passkey.party_key());
        let entry =
            parse_genesis_allocation(&format!("{key}:10")).expect("valid P-256 genesis owner");
        assert_eq!(entry.address, key.to_string());
        assert_eq!(entry.balance, 10);
    }

    #[test]
    fn shutdown_waits_for_deferred_verification() {
        commonware_runtime::deterministic::Runner::default().start(|context| async move {
            let engine = Handle::from_future(std::future::pending());
            let mailboxes = TaskTracker::new();
            let verify = mailboxes.token();
            let mut stop =
                std::pin::pin!(graceful_stop(context.child("validator"), engine, mailboxes));

            assert!(futures::poll!(&mut stop).is_pending());
            assert!(context.stopped().now_or_never().is_none());
            drop(verify);
            stop.await;
            assert_eq!(context.stopped().await.unwrap(), 0);
        });
    }
}

fn spawn_metrics_server(context: tokio::Context, addr: SocketAddr) {
    use axum::{Router, routing::get};

    context.child("metrics").spawn(move |context| async move {
        let listener = ::tokio::net::TcpListener::bind(addr)
            .await
            .expect("failed to bind metrics server");
        let metrics_context = std::sync::Arc::new(context);

        let app = Router::new().route(
            "/metrics",
            get({
                let metrics_context = metrics_context.clone();
                move || {
                    let metrics_context = metrics_context.clone();
                    async move {
                        axum::http::Response::builder()
                            .status(axum::http::StatusCode::OK)
                            .header(
                                axum::http::header::CONTENT_TYPE,
                                "text/plain; version=0.0.4",
                            )
                            .body(axum::body::Body::from(metrics_context.encode()))
                            .expect("failed to create response")
                    }
                }
            }),
        );

        axum::serve(listener, app.into_make_service())
            .await
            .expect("could not serve metrics");
    });
}

#[cfg(unix)]
fn shutdown_signal() -> impl Future<Output = &'static str> {
    use ::tokio::signal::unix::{SignalKind, signal};

    let interrupt = signal(SignalKind::interrupt());
    let terminate = signal(SignalKind::terminate());
    async move {
        let mut interrupt = match interrupt {
            Ok(signal) => signal,
            Err(err) => {
                warn!(?err, "failed to install SIGINT handler");
                return "sigint";
            }
        };
        match terminate {
            Ok(mut terminate) => ::tokio::select! {
                _ = interrupt.recv() => "sigint",
                _ = terminate.recv() => "sigterm",
            },
            Err(err) => {
                warn!(
                    ?err,
                    "failed to install SIGTERM handler, falling back to SIGINT only"
                );
                interrupt.recv().await;
                "sigint"
            }
        }
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() -> &'static str {
    if let Err(err) = ::tokio::signal::ctrl_c().await {
        warn!(?err, "failed waiting for shutdown signal");
    }
    "ctrl_c"
}

#[derive(Clone, Copy)]
enum ShutdownTrigger {
    Signal(&'static str),
    NetworkExited,
    EngineExited,
    LightClientServerExited,
    ChainPeerServiceExited,
    RelayExited,
}

// Deferred clones the application into each background proposal and verification.
#[derive(Clone)]
struct ConsensusMailbox {
    mailbox: crate::execution::pipeline::Mailbox<Scheme>,
    _guard: TaskTrackerToken,
    timestamp_ahead: commonware_runtime::telemetry::metrics::Counter,
}

impl ConsensusApplication<tokio::Context> for ConsensusMailbox {
    type Verifier = Scheme;
    type Input = ();
    type Context = crate::domain::Context;
    type Block = crate::HellasBlock;

    async fn propose(
        &mut self,
        context: (tokio::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<commonware_cryptography::Digested<Self::Block>> {
        self.mailbox.propose(context, ancestry, input).await
    }

    async fn verify(
        &mut self,
        context: (tokio::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        // Deferred notarizes optimistically. Certification waits for the local clock.
        let Some(block) = ancestry.clone().next().await else {
            return false;
        };
        let clock = &context.0;
        let mut delay = block.inner().vote_delay_ms(clock.current().epoch_millis());
        if delay != 0 {
            self.timestamp_ahead.inc();
            while delay != 0 {
                clock
                    .sleep(Duration::from_millis(
                        delay.min(hellas_kernel::MAX_BLOCK_TIME_LEAD_MS),
                    ))
                    .await;
                delay = block.inner().vote_delay_ms(clock.current().epoch_millis());
            }
        }
        self.mailbox.verify(context, ancestry).await
    }
}

async fn graceful_stop(context: impl Spawner + Clock, engine: Handle<()>, mailboxes: TaskTracker) {
    let stop_consensus = async move {
        engine.abort();
        let _ = engine.await;
        // Cancellation can race a verification running on another worker.
        // Keep Stateful alive until the last consensus caller exits.
        mailboxes.close();
        mailboxes.wait().await;
    };
    if let Err(err) = context.timeout(SHUTDOWN_TIMEOUT, stop_consensus).await {
        warn!(?err, "consensus shutdown timed out, forcing exit");
        std::process::exit(1);
    }
    stop_runtime(context).await;
}

async fn stop_runtime(context: impl Spawner) {
    if let Err(err) = context.stop(0, Some(SHUTDOWN_TIMEOUT)).await {
        warn!(?err, "runtime stop failed or timed out");
    }
}

/// Run all `ValidatorConfig` validations the runtime would perform at startup.
/// Used by `validator check-config` and by `nix build` via runCommand.
fn validate_relay_urls(
    validator_config: &ValidatorConfig,
    genesis: &Genesis,
    private_key: &ed25519::PrivateKey,
) -> Result<(), ValidatorError> {
    let mut seen = BTreeSet::new();
    for relay_url in &validator_config.relay_urls {
        let request = authenticated_relay_request(
            relay_url,
            genesis,
            private_key,
            0,
            [0; hellas_wire::relay_auth::NONCE_BYTES],
        )?;
        let canonical = request.uri().to_string();
        if !seen.insert(canonical) {
            return Err(ValidatorError::InvalidSetup(format!(
                "duplicate relay URL: {relay_url}"
            )));
        }
    }
    Ok(())
}

/// Export epoch-zero trust from a provisioned validator config, bound to exact genesis bytes.
/// Only public data is returned. Authenticate this output independently before deployment.
pub fn export_trust(
    config: &ValidatorConfig,
    genesis_json: &[u8],
) -> Result<hellas_genesis::TrustDocument, ValidatorError> {
    use commonware_cryptography::{Hasher as _, Sha256};
    let genesis: Genesis = serde_json::from_slice(genesis_json)?;
    config.validate_genesis(&genesis)?;
    let scheme = Scheme::signer(
        &crate::consensus_namespace(
            config.network_id(&genesis)?,
            crate::genesis_digest(&genesis),
        ),
        config.participants(&genesis)?,
        config.decode_threshold_polynomial(&genesis)?,
        config.decode_threshold_share()?,
    )
    .ok_or_else(|| ValidatorError::Scheme("threshold share does not match polynomial".into()))?;
    let trust = hellas_genesis::TrustDocument {
        schema_version: hellas_genesis::TRUST_SCHEMA_VERSION,
        network_id: genesis.network_id,
        genesis_sha256: hex::encode(Sha256::hash(&[genesis_json])),
        epochs: vec![hellas_genesis::TrustEpoch {
            epoch: 0,
            start_height: 0,
            end_height: None,
            threshold_identity: hex::encode(scheme.identity().encode()),
        }],
    };
    trust
        .validate()
        .map_err(|error| ValidatorError::InvalidSetup(error.to_string()))?;
    Ok(trust)
}

fn check_config(
    config_path: PathBuf,
    profile: hellas_genesis::ChainProfile,
) -> Result<(), ValidatorError> {
    let config_str = std::fs::read_to_string(&config_path)?;
    let validator_config: ValidatorConfig = toml::from_str(&config_str)?;
    let genesis = profile.genesis();
    let private_key = validator_config.decode_private_key()?;
    validator_config.decode_threshold_share()?;
    validator_config.decode_threshold_polynomial(genesis)?;
    validator_config.participants(genesis)?;
    validator_config.peer_address_map(genesis)?;
    validator_config.genesis_allocations(genesis)?;
    validate_relay_urls(&validator_config, genesis, &private_key)?;
    println!("ok");
    Ok(())
}

fn run(
    config_path: PathBuf,
    profile: hellas_genesis::ChainProfile,
    home: hellas_private::StoreLocation,
) -> Result<(), ValidatorError> {
    let config_str = std::fs::read_to_string(&config_path)?;
    let validator_config: ValidatorConfig = toml::from_str(&config_str)?;

    let selected_genesis = profile.genesis().clone();
    let expected_threshold_identity = profile
        .static_threshold_identity()
        .map_err(|error| ValidatorError::InvalidSetup(error.to_string()))?;

    let network_id = validator_config.network_id(&selected_genesis)?;
    let private_key = validator_config.decode_private_key()?;
    let me = private_key.public_key();
    let threshold_share = validator_config.decode_threshold_share()?;
    let threshold_polynomial = validator_config.decode_threshold_polynomial(&selected_genesis)?;
    let genesis_allocations = validator_config.genesis_allocations(&selected_genesis)?;

    let git_rev = option_env!("GIT_REV").unwrap_or("unknown");

    let participants = validator_config.participants(&selected_genesis)?;
    let peer_map = validator_config.peer_address_map(&selected_genesis)?;
    validate_relay_urls(&validator_config, &selected_genesis, &private_key)?;
    let relay_private_key = private_key.clone();

    let listen_addr: SocketAddr = format!("0.0.0.0:{}", validator_config.listen_port).parse()?;

    let genesis_digest = crate::genesis_digest(&selected_genesis);
    let namespace = crate::consensus_namespace(network_id, genesis_digest);

    // Build consensus scheme
    let scheme = match Scheme::signer(
        &namespace,
        participants,
        threshold_polynomial,
        threshold_share,
    ) {
        Some(scheme) => scheme,
        None => {
            return Err(ValidatorError::Scheme(
                "threshold share does not match configured participants".to_string(),
            ));
        }
    };
    if scheme.identity().encode().as_ref() != expected_threshold_identity.as_slice() {
        let reason = match profile.known_chain() {
            Some(chain) => format!(
                "this binary is out of date for {}; please update",
                chain.name()
            ),
            None => "threshold identity differs from selected chain".into(),
        };
        return Err(ValidatorError::Scheme(reason));
    }
    let consensus_info = ConsensusInfo {
        validators: scheme
            .participants()
            .iter()
            .map(|public_key| hex::encode(public_key.encode()))
            .collect(),
        threshold_identity: scheme.identity().encode().to_vec(),
        network_id: selected_genesis.network_id.clone(),
    };

    // Configure tokio runtime
    let storage_dir = crate::chain_dir::ChainDir::open(&home, &profile)?.validator();
    let _directory_lock = crate::execution::pipeline::lock(&storage_dir)?;
    if storage_dir.to_str().is_none() {
        return Err(ValidatorError::NonUtf8StorageDirectory(
            storage_dir.clone().into_path_buf(),
        ));
    }
    let metrics_addr = validator_config.metrics_address();
    let runtime_cfg = crate::chain_dir::runtime_config(&storage_dir).with_tcp_nodelay(Some(true));
    let runner = tokio::Runner::new(runtime_cfg);

    runner.start(move |context| async move {
        if let Some(addr) = metrics_addr {
            spawn_metrics_server(context.child("telemetry"), addr);
        }

        info!(
            git_rev,
            version = env!("CARGO_PKG_VERSION"),
            "hellas validator starting",
        );
        if let Some(metrics_addr) = metrics_addr {
            info!(%metrics_addr, "prometheus metrics server started");
        }

        let chain_config = Config::default();
        let mailbox_size = NonZeroUsize::new(chain_config.mailbox_size).unwrap();
        let handshake = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
            Identity::new(me.clone()).with::<Blake3>(private_key, sake::X25519),
            Duration::from_secs(5),
            Duration::from_secs(10),
            Sequential,
        ));
        let keyed: cups::Entry<sake::Keyed<PublicKey, _>> =
            handshake.keyed(sake::X25519, sake::KeyedVersion::V1, cups::Version::V1);
        let committee = NonZeroUsize::new(peer_map.len()).expect("local validator");
        let mut p2p_cfg = lookup::Config::local(
            handshake,
            &namespace,
            listen_addr,
            committee,
            MAX_MESSAGE_SIZE,
            mailbox_size,
        );
        // One static committee. Commonware sizes each queue as retained peers × burst.
        p2p_cfg.tracked_peer_sets = NonZeroUsize::MIN;
        let (mut network, mut oracle) = lookup::Network::new(context.child("network"), p2p_cfg);

        oracle.track(0, keyed.peers(peer_map));

        // Register consensus, marshal resolver, and block broadcast channels.
        let burst =
            NonZeroU32::new((CHANNEL_BACKLOG / committee) as u32).unwrap_or(NonZeroU32::MIN);
        let quota = Quota::per_second(NonZeroU32::MAX).allow_burst(burst);
        let vote = network.register(0, quota);
        let certificate = network.register(1, quota);
        let consensus_resolver = network.register(2, quota);
        let marshal_resolver_network = network.register(3, quota);
        let broadcast_blocks = network.register(4, quota);
        let qmdb_resolver_network = network.register(5, quota);
        let probe_network = network.register(6, quota);

        // Start networking as soon as every channel is registered. A validator
        // with empty state must ask its peers for a state-sync floor before
        // marshal can be built; marshal startup may also need the broadcast
        // buffer, whose engine first subscribes to the peer set. Inbound
        // traffic for consumers that have not started yet is dropped by p2p
        // and retried by its sender.
        let network_handle = network.start();

        // Publish process uptime as a prometheus gauge, updated every second.
        let uptime_gauge: Gauge<i64, AtomicI64> = Gauge::default();
        let _uptime_registration = context.child("process").register(
            "uptime_seconds",
            "seconds since the validator process started",
            uptime_gauge.clone(),
        );
        let boot = context.current();
        context.child("uptime").spawn(move |context| async move {
            // Each second is a deadline from boot, so a late wake cannot drift it.
            let mut seconds = 0;
            loop {
                seconds += 1;
                context
                    .sleep_until(boot + Duration::from_secs(seconds))
                    .await;
                uptime_gauge.set(seconds as i64);
            }
        });

        let partition_prefix = "chain".to_owned();
        let page_cache = chain_config.page_cache();
        let genesis_leader = scheme
            .participants()
            .iter()
            .next()
            .cloned()
            .unwrap_or_else(|| me.clone());
        let mut application = crate::app::ApplicationFor::<Scheme>::new(
            context.child("app"),
            network_id,
            crate::genesis_digest(&selected_genesis),
            genesis_leader,
            genesis_allocations.clone(),
            &partition_prefix,
            ApplicationConfig {
                page_cache_size: chain_config.page_cache_size,
                page_cache_count: chain_config.page_cache_count,
            },
        )
        .await;
        let mempool = application.mempool();
        let owner_index = application.owner_index();
        let genesis_block = application.genesis_block();
        let stateful_startup_context = context.child("stateful_startup");
        let mut plan = SyncPlan::<_, Scheme, Standard<crate::HellasBlock>>::init(
            stateful_startup_context,
            partition_prefix.clone(),
            (),
        )
        .await;
        let trust = commonware_cryptography::certificate::ConstantProvider::new(scheme.clone());
        let (probe, probe_mailbox) = Probe::new(ProbeConfig {
            context: context.child("probe"),
            provider: trust.clone(),
            strategy: Sequential,
            mailbox_size,
            blocker: oracle.clone(),
            minimum_epoch: Epoch::zero(),
            retry_timeout: commonware_utils::NZDuration!(PROBE_RETRY),
        });
        let probe_handle = probe.start(probe_network);
        // Peers may have pruned the blocks between genesis and their tip, so
        // a validator that has never executed anything state-syncs from the
        // highest finalization f + 1 peers vouch for. A whole network
        // starting from genesis has no finalizations to offer; after the
        // wait it replays from genesis as before.
        // A fresh single-validator node has no other validator to offer
        // a floor. Reachability must not bypass probing a larger committee.
        let has_other_validator = scheme.participants().iter().any(|key| key != &me);
        if plan.may_sync() && has_other_validator {
            let floor = ::tokio::select! {
                floor = probe_mailbox.subscribe() => Some(floor),
                () = context.sleep(PROBE_WAIT) => None,
            };
            match floor {
                Some(Ok(floor)) => {
                    info!(round = ?floor.round(), "state syncing from a peer-certified floor");
                    plan = plan.set_floor(floor).await;
                }
                Some(Err(_)) => panic!("floor probe stopped"),
                None => info!("no peer offered a finalization; starting from genesis"),
            }
        }
        crate::execution::pipeline::verify_floor(&plan, &trust)
            .expect("provisioned floor certificate");
        let startup = plan.completed();
        let sync_floor = plan.floor().cloned();

        let epocher = FixedEpocher::new(NonZeroU64::new(u64::MAX).unwrap());
        let (marshal_actor, chain_indexer, floor) = crate::indexer::init(
            context.child("archive"),
            &partition_prefix,
            &chain_config,
            plan.marshal_start(
                commonware_cryptography::Digested::compute(
                    genesis_block.clone(),
                    &commonware_parallel::Sequential,
                )
                .await,
            ),
            trust,
            epocher.clone(),
            #[cfg(feature = "indexer-api")]
            None,
        )
        .await;
        let marshal_mailbox = chain_indexer.marshal.clone();
        let archive_blocks = validator_config.archive_blocks;
        if archive_blocks.is_some() {
            application.publication = Some(crate::execution::pipeline::Publication {
                archive: chain_indexer.clone(),
                retention: archive_blocks,
                readiness: std::sync::Arc::default(),
                #[cfg(feature = "indexer-api")]
                index: None,
            });
        }

        let broadcast_config = buffered::Config {
            name: me.clone(),
            blocker: oracle.clone(),
            strategy: Sequential,
            mailbox_size,
            deque_size: chain_config.broadcast_cache_per_peer,
            priority: false,
            codec_config: (),
            peer_provider: oracle.clone(),
        };
        let (broadcast_engine, buffer) =
            buffered::Engine::new(context.child("broadcast"), broadcast_config);
        let broadcast_handle = broadcast_engine.start(broadcast_blocks);

        let resolver_cfg = marshal_resolver::Config {
            name: me.clone(),
            peer_provider: oracle.clone(),
            blocker: oracle.clone(),
            mailbox_size,
            fetch_timeout: commonware_utils::NZDuration!(chain_config.fetch_timeout),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        };
        let resolver = marshal_resolver::init(
            context.child("marshal_resolver"),
            resolver_cfg,
            marshal_resolver_network,
        );

        let processed = floor.processed().map(|position| position.height());
        let (publisher, snapshots) =
            commonware_glue::stateful::db::Publisher::new(&context.child("snapshots"));
        let (qmdb_resolver_actor, qmdb_sync_resolver) =
            qmdb_resolver::Actor::<_, PublicKey, _, _, mmr::Family, _, _>::new(
                context.child("qmdb_resolver"),
                qmdb_resolver::Config {
                    peer_provider: oracle.clone(),
                    blocker: oracle.clone(),
                    operation_codec_config: (),
                    mailbox_size,
                    me: Some(me.clone()),
                    fetch_timeout: commonware_utils::NZDuration!(chain_config.fetch_timeout),
                    fetch_retry_delay: Duration::from_millis(100),
                    max_serve_ops: NZU64!(64),
                    priority_requests: false,
                    priority_responses: false,
                },
                snapshots.clone(),
            );
        let qmdb_resolver_handle = qmdb_resolver_actor.start(qmdb_resolver_network);

        let (stateful_actor, stateful_mailbox) = crate::execution::pipeline::init(
            context.child("stateful"),
            application,
            &chain_config,
            (marshal_mailbox.clone(), floor),
            plan,
            (qmdb_sync_resolver.clone(), publisher),
            archive_blocks,
        );

        let simplex_context = context.child("simplex");
        let consensus_mailboxes = TaskTracker::new();
        let deferred = Deferred::new(
            simplex_context.child("deferred"),
            ConsensusMailbox {
                mailbox: stateful_mailbox.clone(),
                _guard: consensus_mailboxes.token(),
                timestamp_ahead: context.register(
                    "blocks_delayed_timestamp_ahead",
                    "Block certifications delayed by a future timestamp",
                    commonware_runtime::telemetry::metrics::raw::Counter::default(),
                ),
            },
            marshal_mailbox.clone(),
            epocher,
        );
        let (activity_tx, _) = ::tokio::sync::broadcast::channel(1024);
        let simplex_config = simplex::Config {
            scheme,
            elector: RoundRobin::<commonware_cryptography::Sha256>::default(),
            blocker: oracle.clone(),
            automaton: deferred.clone(),
            relay: deferred.clone(),
            reporter: ActivityReporter::new(deferred, activity_tx.clone()),
            strategy: Sequential,
            partition: format!("{partition_prefix}-simplex"),
            mailbox_size,
            epoch: Epoch::zero(),
            floor: sync_floor.map_or_else(
                || simplex::config::Floor::Genesis(genesis_block.digest()),
                simplex::config::Floor::Finalized,
            ),
            replay_buffer: NonZeroUsize::new(chain_config.replay_buffer)
                .unwrap_or(NonZeroUsize::MIN),
            write_buffer: NonZeroUsize::new(chain_config.write_buffer).unwrap_or(NonZeroUsize::MIN),
            page_cache,
            track_historical_votes: false,
            views_per_section: NZU64!(1024),
            leader_timeout: commonware_utils::NZDuration!(chain_config.leader_timeout),
            certification_timeout: chain_config.certification_timeout,
            timeout_retry: commonware_utils::NZDuration!(chain_config.nullify_retry),
            view_retention: ViewDelta::new(chain_config.activity_timeout),
            skip: simplex::SkipPolicy::Enabled {
                timeout: chain_config.skip_timeout,
                budget: simplex::SkipBudget::Participants,
            },
            fetch_timeout: commonware_utils::NZDuration!(chain_config.fetch_timeout),
            fetch_retry_delay: Duration::from_millis(100),
            forward: ForwardPolicy::Disabled,
        };
        let simplex_engine = simplex::Engine::new(simplex_context, simplex_config);

        let marshal_handle = marshal_actor.start(stateful_mailbox.clone(), buffer, resolver);
        // Serve peers' floor probes from this validator's marshal.
        probe_mailbox.attach(marshal_mailbox.clone());
        let stateful_handle = stateful_actor.start();

        let databases = stateful_mailbox.subscribe_databases().await;
        let restored = crate::execution::pipeline::restore(
            &chain_indexer,
            &databases,
            &owner_index,
            startup.into_iter().chain(processed).max(),
            &genesis_block,
        )
        .await
        .expect("executed chain checkpoint");
        if let Some(retain) = archive_blocks {
            // Finalization only moves the floor forward; apply the window to
            // whatever a previous run left behind before serving.
            chain_indexer.retain_from(
                restored.saturating_sub(retain.get() - 1),
                restored.saturating_sub(retain.get().max(2) - 1),
            );
        }
        let startup_root = databases.read().await.expect("live database").root();
        // Install signal handlers before consensus can issue its first request.
        let signal_waiter = shutdown_signal().map(ShutdownTrigger::Signal).boxed();
        info!(?startup_root, "application startup barrier passed");

        // Simplex can immediately ask Marshal for its proposal parent. If that
        // overtakes Stateful's startup block lookup, startup waits in a circle.
        // Start consensus only once the application database handoff is
        // complete.
        let mut engine_handle = simplex_engine.start(vote, certificate, consensus_resolver);

        let light_client = LocalLightClient::new(
            databases.clone(),
            owner_index.clone(),
            mempool.clone(),
            chain_indexer.clone(),
            consensus_info.clone(),
        );
        let peer_key: [u8; 32] = relay_private_key
            .encode()
            .as_ref()
            .try_into()
            .expect("an Ed25519 private key is 32 bytes");
        let peer_endpoint = crate::node::bind_validator_endpoint(
            iroh::SecretKey::from_bytes(&peer_key),
            validator_config.chain_sync_bind,
        )
        .await
        .unwrap_or_else(|error| panic!("chain peer endpoint failed to bind: {error}"));
        let peer_service = ::tokio::spawn(crate::node::serve_validator_endpoint(
            chain_indexer.clone(),
            activity_tx.clone(),
            peer_endpoint.clone(),
            move || snapshots.latest(),
            crate::ConsensusVerifier::new(&consensus_info, genesis_digest)
                .expect("provisioned consensus identity"),
            context.child("chain_sync"),
        ));
        let light_client_rpc_state = LightClientRpcState::new(context.child("light_client"));
        let light_client_server_handle = if let Some(addr) = validator_config.light_client_bind {
            Some(
                spawn_light_client_server(
                    addr,
                    light_client.clone(),
                    activity_tx.clone(),
                    light_client_rpc_state.clone(),
                )
                .await
                .unwrap_or_else(|source| {
                    panic!("{}", ValidatorError::LightClientBind { addr, source })
                }),
            )
        } else {
            None
        };
        let relay_handles: Vec<_> = validator_config
            .relay_urls
            .iter()
            .cloned()
            .map(|relay_url| {
                let genesis = selected_genesis.clone();
                let private_key = relay_private_key.clone();
                let light_client = light_client.clone();
                let activity_tx = activity_tx.clone();
                let rpc_state = light_client_rpc_state.clone();
                context.child("relay").spawn(move |context| async move {
                    let mut retry = RELAY_RETRY_MIN;
                    loop {
                        let connected_at = context.current();
                        info!(%relay_url, "connecting light client relay");
                        match serve_light_client_relay(
                            &relay_url,
                            &genesis,
                            &private_key,
                            light_client.clone(),
                            activity_tx.clone(),
                            rpc_state.clone(),
                        )
                        .await
                        {
                            Ok(()) => warn!(%relay_url, "light client relay disconnected"),
                            Err(error) => {
                                warn!(%relay_url, %error, "light client relay connection failed");
                            }
                        }
                        if context.current() >= connected_at + RELAY_HEALTHY {
                            retry = RELAY_RETRY_MIN;
                        }
                        context.sleep(retry).await;
                        retry = retry.saturating_mul(2).min(RELAY_RETRY_MAX);
                    }
                })
            })
            .collect();

        let network_waiter = network_handle
            .map(|_| ShutdownTrigger::NetworkExited)
            .boxed();
        let engine_waiter = (&mut engine_handle)
            .map(|_| ShutdownTrigger::EngineExited)
            .boxed();
        let marshal_waiter = marshal_handle
            .map(|_| ShutdownTrigger::EngineExited)
            .boxed();
        let broadcast_waiter = broadcast_handle
            .map(|_| ShutdownTrigger::EngineExited)
            .boxed();
        let stateful_waiter = stateful_handle
            .map(|_| ShutdownTrigger::EngineExited)
            .boxed();
        let qmdb_resolver_waiter = qmdb_resolver_handle
            .map(|_| ShutdownTrigger::EngineExited)
            .boxed();
        let probe_waiter = probe_handle.map(|_| ShutdownTrigger::EngineExited).boxed();
        let light_client_server_waiter = light_client_server_handle.map(|handle| {
            handle
                .map(|_| ShutdownTrigger::LightClientServerExited)
                .boxed()
        });
        let mut waiters = vec![
            signal_waiter,
            network_waiter,
            engine_waiter,
            marshal_waiter,
            broadcast_waiter,
            stateful_waiter,
            qmdb_resolver_waiter,
            probe_waiter,
            peer_service
                .map(|_| ShutdownTrigger::ChainPeerServiceExited)
                .boxed(),
        ];
        if let Some(waiter) = light_client_server_waiter {
            waiters.push(waiter);
        }
        waiters.extend(
            relay_handles
                .into_iter()
                .map(|handle| handle.map(|_| ShutdownTrigger::RelayExited).boxed()),
        );

        let (trigger, _, _) = futures::future::select_all(waiters).await;
        // Close peers before stopping the runtime. A second signal must
        // interrupt this wait as well as the consensus shutdown.
        let close_peers = peer_endpoint.close();

        match trigger {
            ShutdownTrigger::Signal(signal) => {
                let force = shutdown_signal();
                info!(signal, "received shutdown signal");
                ::tokio::select! {
                    () = async {
                        close_peers.await;
                        graceful_stop(context, engine_handle, consensus_mailboxes).await;
                    } => return,
                    second = force => {
                        // The CLI queues this best-effort warning without waiting for stderr.
                        warn!(signal = second, "received second shutdown signal, forcing exit");
                        std::process::exit(1);
                    }
                }
            }
            ShutdownTrigger::NetworkExited => {
                warn!("network task exited unexpectedly; triggering shutdown");
            }
            ShutdownTrigger::EngineExited => {
                warn!("engine task exited unexpectedly; triggering shutdown");
            }
            ShutdownTrigger::ChainPeerServiceExited => {
                warn!("chain peer service exited unexpectedly; triggering shutdown");
            }
            ShutdownTrigger::LightClientServerExited => {
                warn!("light-client server exited unexpectedly; triggering shutdown");
            }
            ShutdownTrigger::RelayExited => {
                warn!("relay task exited unexpectedly; triggering shutdown");
            }
        }

        // Let systemd restart the validator after an unexpected task exit.
        close_peers.await;
        stop_runtime(context).await;
        std::process::exit(1);
    });
    Ok(())
}

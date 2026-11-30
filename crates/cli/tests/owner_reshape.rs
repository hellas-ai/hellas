#![cfg_attr(
    feature = "validator",
    expect(
        clippy::disallowed_methods,
        reason = "inventory class A/B/C: test timing fixtures pending their rollout"
    )
)]
#![cfg(feature = "validator")]

use hellas_chain::{
    LightClient as _,
    client::RemoteLightClient,
    config::ValidatorConfig,
    domain::{ObjectKey, SettlementKey, Transaction},
};
use hellas_channel::test_support::HANG_GUARD;
use hellas_kernel::SoftPasskey;
use hellas_kernel::{Auth, CoinId, Secp256k1Signer};
use hellas_sdk::coin_owner::OwnerReshape;
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::Duration,
};

const CLI: &str = env!("CARGO_BIN_EXE_hellas");
fn command(home: &Path) -> Command {
    let mut command = Command::new(CLI);
    command
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("data"));
    command
}
fn output(mut command: Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}
fn port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
struct Validator {
    process: Child,
    log: PathBuf,
}
impl Drop for Validator {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
async fn coin(client: &RemoteLightClient, id: CoinId) -> hellas_chain::domain::Coin {
    tokio::time::timeout(HANG_GUARD, async {
        loop {
            if let Ok(Some(snapshot)) = client.get_objects(vec![ObjectKey::Coin(id)]).await
                && let Some(coin) = snapshot.coin(id).unwrap()
            {
                return coin;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("coin finalized")
}
fn result_coin(output: Output) -> CoinId {
    let text = String::from_utf8(output.stdout).unwrap();
    let id = text
        .lines()
        .find_map(|line| line.strip_prefix("coin_id "))
        .expect("output coin id");
    CoinId::from_bytes(hex::decode(id).unwrap().try_into().unwrap())
}

fn start_validator(
    home: &Path,
    committee_size: usize,
    allocations: [String; 2],
) -> (Validator, String, ValidatorConfig, PathBuf) {
    let rpc = format!("ws://127.0.0.1:{}", port());
    let genesis_path = home.join("genesis.json");
    let mut config_command = command(home);
    config_command.args([
        "chain",
        "validator",
        "config",
        "-n",
        &committee_size.to_string(),
        "--seed",
        "719",
        "--network-id",
        "hellas-owner-reshape-1",
        "--start-port",
        &port().to_string(),
        "--metrics-port",
        &port().to_string(),
        "--light-client-bind",
        rpc.strip_prefix("ws://").unwrap(),
        "--genesis-allocation",
        &allocations[0],
        "--genesis-allocation",
        &allocations[1],
        "--genesis-out",
        genesis_path.to_str().unwrap(),
    ]);
    let config_output = output(config_command);
    let config: ValidatorConfig =
        toml::from_str(std::str::from_utf8(&config_output.stdout).unwrap()).unwrap();
    let config_path = home.join("validator.toml");
    std::fs::write(&config_path, &config_output.stdout).unwrap();
    let genesis_json = std::fs::read_to_string(&genesis_path).unwrap();
    let trust = hellas_chain::validator::export_trust(&config, genesis_json.as_bytes()).unwrap();
    let chain_path = home.join("chain.json");
    std::fs::write(
        &chain_path,
        serde_json::to_vec(&serde_json::json!({
            "trust": trust,
            "validators": [rpc],
            "genesis_json": genesis_json,
        }))
        .unwrap(),
    )
    .unwrap();
    let log = home.join("validator.log");
    let mut start = command(home);
    start
        .env("RUST_LOG", "info")
        .arg("--chain-config")
        .arg(&chain_path)
        .args(["chain", "validator", "run", "--config"])
        .arg(&config_path)
        .stdout(Stdio::from(std::fs::File::create(&log).unwrap()))
        .stderr(Stdio::from(
            std::fs::OpenOptions::new().append(true).open(&log).unwrap(),
        ));
    let validator = Validator {
        process: start.spawn().unwrap(),
        log,
    };
    (validator, rpc, config, chain_path)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_prepare_and_cli_delegate_sweep_execute_on_a_real_validator() {
    let home = tempfile::tempdir().unwrap();
    let passkey = SoftPasskey::from_secret_scalar([21; 32]).unwrap();
    let native = Secp256k1Signer::from_secret_scalar([22; 32]).unwrap();
    let node = Secp256k1Signer::from_secret_scalar([23; 32]).unwrap();
    let key_path = home.path().join("owner.key");
    hellas_private::write_secret_file(&key_path, ".key", &[21; 32]).unwrap();
    let started = std::time::Instant::now();
    let (validator, rpc, config, chain_path) = start_validator(
        home.path(),
        1,
        [
            format!("{}:1000", SettlementKey::from(passkey.party_key())),
            format!("{}:2000", SettlementKey::from(native.party_key())),
        ],
    );
    let profile = hellas_sdk::work_config::load_chain_profile(&chain_path).unwrap();
    let network = config.network_id(profile.genesis()).unwrap();
    let verifier = std::sync::Arc::new(
        hellas_chain::proof_verify::ProofVerifier::for_profile(&profile).unwrap(),
    );
    let client = tokio::time::timeout(HANG_GUARD, async {
        loop {
            if let Ok(client) = RemoteLightClient::connect(rpc.clone(), verifier.clone()).await
                && let Ok(info) = client.get_consensus_info().await
            {
                let _ = info;
                break client;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "validator did not start: {}",
            std::fs::read_to_string(&validator.log).unwrap()
        )
    });
    eprintln!("single-validator RPC ready after {:?}", started.elapsed());
    let mut owner_ids = Vec::new();
    for index in 0..2 {
        let id = CoinId::from_bytes(hellas_chain::domain::genesis_object_id(index).into());
        let found = coin(&client, id).await;
        owner_ids.push((found.owner.into_kernel(), id));
    }
    // Both owner curves use the identical SDK preparation and Auth verification
    // path against finalized state; consensus executes the submitted reshapes.
    for owner in [passkey.party_key(), native.party_key()] {
        let id = owner_ids.iter().find(|(key, _)| *key == owner).unwrap().1;
        for selected in [
            vec![],
            vec![id, id],
            vec![id; hellas_kernel::MAX_EDGE_INPUTS + 1],
        ] {
            assert!(matches!(
                OwnerReshape::prepare(
                    &client,
                    network,
                    owner,
                    &selected,
                    hellas_kernel::CoinDelegation::None,
                    None
                )
                .await,
                Err(hellas_sdk::coin_owner::CoinOwnerError::Inputs)
            ));
        }
        let foreign = owner_ids.iter().find(|(key, _)| *key != owner).unwrap().1;
        for absent in [foreign, CoinId::from_bytes([0xff; 32])] {
            assert!(
                matches!(OwnerReshape::prepare(&client, network, owner, &[absent], hellas_kernel::CoinDelegation::None, None).await,
                Err(hellas_sdk::coin_owner::CoinOwnerError::Missing(actual)) if actual == absent)
            );
        }
        let plan = OwnerReshape::prepare(
            &client,
            network,
            owner,
            &[id],
            hellas_kernel::CoinDelegation::Plain(node.party_key()),
            None,
        )
        .await
        .unwrap();
        let auth = if owner == passkey.party_key() {
            Auth::webauthn(passkey.sign(plan.payload_hash()).unwrap())
        } else {
            Auth::native(native.sign(plan.payload_hash()))
        };
        let delegated = plan.output_ids().as_slice()[0];
        client
            .submit_tx(Transaction::Kernel(plan.authorize(auth).unwrap()))
            .await
            .unwrap();
        let found = coin(&client, delegated).await;
        assert_eq!(found.owner.into_kernel(), owner);
        assert_eq!(
            found.delegate().map(SettlementKey::into_kernel),
            Some(node.party_key())
        );
        let mut final_id = delegated;
        if owner == passkey.party_key() {
            let mut sweep = command(home.path());
            sweep
                .arg("--passkey")
                .arg(&key_path)
                .arg("--chain-config")
                .arg(&chain_path)
                .args(["chain", "sweep", "--rpc", &rpc])
                .args(["--coin", &hex::encode(delegated.to_bytes())]);
            let swept = result_coin(output(sweep));
            assert_eq!(coin(&client, swept).await.delegate(), None);
            let mut delegate = command(home.path());
            delegate
                .arg("--passkey")
                .arg(&key_path)
                .arg("--chain-config")
                .arg(&chain_path)
                .args(["chain", "delegate", "--rpc", &rpc])
                .args([
                    "--coin",
                    &hex::encode(swept.to_bytes()),
                    "--node",
                    &SettlementKey::from(node.party_key()).to_string(),
                    "--deposit-max",
                    "20",
                    "--deposit-max-award",
                    "3",
                    "--deposit-max-job-price",
                    "7",
                    "--deposit-expiry",
                    "9000",
                ]);
            let restored = result_coin(output(delegate));
            let found = coin(&client, restored).await;
            assert_eq!(
                found.delegate().map(SettlementKey::into_kernel),
                Some(node.party_key())
            );
            assert_eq!(
                found.delegation.scope(),
                Some(hellas_kernel::DepositScope {
                    max_deposit: 20,
                    max_award: 3,
                    remainder: hellas_kernel::PayoutDestination::commitment(None),
                    max_job_price: 7,
                    expiry: hellas_kernel::BlockHeight::new(9000)
                })
            );
            assert_eq!(found.value, 1000);
            final_id = restored;
        }
        let sweep = OwnerReshape::prepare(
            &client,
            network,
            owner,
            &[final_id],
            hellas_kernel::CoinDelegation::None,
            None,
        )
        .await
        .unwrap();
        let auth = if owner == passkey.party_key() {
            Auth::webauthn(passkey.sign(sweep.payload_hash()).unwrap())
        } else {
            Auth::native(native.sign(sweep.payload_hash()))
        };
        let swept = sweep.output_ids().as_slice()[0];
        client
            .submit_tx(Transaction::Kernel(sweep.authorize(auth).unwrap()))
            .await
            .unwrap();
        let found = coin(&client, swept).await;
        assert_eq!(found.owner.into_kernel(), owner);
        assert_eq!(found.delegate(), None);
        // A transfer must reject malformed recipients before asking for a signature.
        let mut invalid_point = [0xff; 33];
        invalid_point[0] = 2;
        for bytes in [[0; 33], [0xff; 33], invalid_point] {
            let invalid = hellas_kernel::Key::from_bytes(bytes);
            assert!(
                matches!(
                    OwnerReshape::pay(&client, network, owner, &[swept], invalid, 37).await,
                    Err(hellas_sdk::coin_owner::CoinOwnerError::Recipient)
                ),
                "invalid recipient accepted"
            );
        }
        for recipient in [passkey.party_key(), native.party_key()] {
            assert!(
                OwnerReshape::pay(&client, network, owner, &[swept], recipient, 37)
                    .await
                    .is_ok(),
                "supported recipient rejected"
            );
        }
        if owner == passkey.party_key() {
            assert!(
                OwnerReshape::pay(&client, network, owner, &[swept], native.party_key(), 0)
                    .await
                    .is_err()
            );
            assert!(
                OwnerReshape::pay(&client, network, owner, &[swept], native.party_key(), 1001)
                    .await
                    .is_err()
            );
            let mut send = command(home.path());
            send.arg("--passkey")
                .arg(&key_path)
                .arg("--chain-config")
                .arg(&chain_path)
                .args(["chain", "send", "--rpc", &rpc])
                .args([
                    "--coin",
                    &hex::encode(swept.to_bytes()),
                    "--to",
                    &SettlementKey::from(native.party_key()).to_string(),
                    "--amount",
                    "37",
                ]);
            let output = output(send);
            let ids: Vec<_> = String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .filter_map(|line| line.strip_prefix("coin_id "))
                .map(|id| CoinId::from_bytes(hex::decode(id).unwrap().try_into().unwrap()))
                .collect();
            assert_eq!(ids.len(), 2);
            let payment = coin(&client, ids[0]).await;
            let change = coin(&client, ids[1]).await;
            assert_eq!(payment.owner.into_kernel(), native.party_key());
            assert_eq!(payment.value, 37);
            assert_eq!(payment.delegate(), None);
            assert_eq!(change.owner.into_kernel(), owner);
            assert_eq!(change.value, 963);
            assert_eq!(change.delegate(), None);
            assert!(
                OwnerReshape::pay(&client, network, owner, &[swept], native.party_key(), 37)
                    .await
                    .is_err()
            );
        }
    }
}

// A configured committee still probes even when none of its other validators
// is running. This protects against using current connectivity as membership.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multi_validator_committee_waits_for_a_peer_floor_before_rpc_startup() {
    let home = tempfile::tempdir().unwrap();
    let owner = Secp256k1Signer::from_secret_scalar([24; 32]).unwrap();
    let other_owner = Secp256k1Signer::from_secret_scalar([25; 32]).unwrap();
    let started = std::time::Instant::now();
    let (mut validator, rpc, _, chain_path) = start_validator(
        home.path(),
        4,
        [
            format!("{}:1000", SettlementKey::from(owner.party_key())),
            format!("{}:2000", SettlementKey::from(other_owner.party_key())),
        ],
    );
    let profile = hellas_sdk::work_config::load_chain_profile(&chain_path).unwrap();
    let verifier = std::sync::Arc::new(
        hellas_chain::proof_verify::ProofVerifier::for_profile(&profile).unwrap(),
    );
    // A hang guard, not a speed requirement: the property is that RPC starts
    // only after the full peer-floor probe, asserted below.
    let client = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            assert!(
                validator.process.try_wait().unwrap().is_none(),
                "validator exited: {}",
                std::fs::read_to_string(&validator.log).unwrap()
            );
            if let Ok(client) = RemoteLightClient::connect(rpc.clone(), verifier.clone()).await
                && let Ok(info) = client.get_consensus_info().await
            {
                assert_eq!(info.validators.len(), 4);
                break client;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "RPC did not start after the peer-floor wait: {}",
            std::fs::read_to_string(&validator.log).unwrap()
        )
    });
    // Allow startup work before the probe, never a shorter probe wait.
    assert!(started.elapsed() >= Duration::from_secs(30));
    assert!(
        std::fs::read_to_string(&validator.log)
            .unwrap()
            .contains("no peer offered a finalization; starting from genesis")
    );
    eprintln!("four-validator RPC ready after {:?}", started.elapsed());
    drop(client);
}

use super::*;
use std::os::unix::fs::PermissionsExt;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headless_gateway_hands_its_bearer_to_an_authenticated_client() {
    let root = tempfile::tempdir().unwrap();
    let cli = Cli::new(root.path(), "headless", ROOT_PASSKEY);
    let key = root.path().join("upstream.key");
    let bearer = root.path().join("bearer");
    hellas_private::write_secret_file(&key, ".key", b"upstream-secret").unwrap();
    // Replacing an existing public file must still publish a private one.
    std::fs::write(&bearer, "old").unwrap();
    std::fs::set_permissions(&bearer, std::fs::Permissions::from_mode(0o644)).unwrap();
    let upstream = format!("api=https://example.com/v1,key-file={}", key.display());
    let config = root.path().join("gateway.toml");
    std::fs::write(
        &config,
        toml::to_string(&json!({
            "models": ["model@api"],
            "upstreams": {"api": {"url": "https://example.com/v1", "key_file": "credential:upstream.key"}},
            "listeners": {"frontend": {"kind": "http", "bind": "127.0.0.1:0", "zdr": true}}
        }))
        .unwrap(),
    )
    .unwrap();
    let log = root.path().join("headless.log");
    let output = std::fs::File::create(&log).unwrap();
    let mut command = cli.command(&[
        "gateway",
        "--config",
        string(&config),
        "--bearer-file",
        string(&bearer),
    ]);
    command.env("CREDENTIALS_DIRECTORY", root.path());
    // A new session has no controlling terminal, regardless of the test runner.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .spawn()
        .unwrap();
    let mut process = Process { child, log };
    let address = process.wait_for("Gateway: ").await;
    let token = std::fs::read_to_string(&bearer).unwrap();
    assert_ne!(token.trim(), "old");
    assert_eq!(
        std::fs::metadata(&bearer).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let client = reqwest::Client::new();
    assert_eq!(
        client
            .get(format!("{address}/v1/models"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let discovery = client
        .get(format!("{address}/v1/models"))
        .bearer_auth(token.trim())
        .send()
        .await
        .unwrap();
    assert_eq!(discovery.status(), reqwest::StatusCode::OK);
    let models: Value = discovery.json().await.unwrap();
    assert_eq!(models["data"].as_array().unwrap().len(), 1);
    assert_eq!(models["data"][0]["id"], "model");
    assert_eq!(
        client
            .post(format!("{address}/v1/chat/completions"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let response = client
        .post(format!("{address}/v1/chat/completions"))
        .bearer_auth(token.trim())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    assert!(!response.text().await.unwrap().is_empty());
    assert!(
        !std::fs::read_to_string(&process.log)
            .unwrap()
            .contains(token.trim())
    );
    process.stop().await;

    let mut command = cli.command(&[
        "gateway",
        "--require-auth",
        "--upstream",
        &upstream,
        "--model",
        "model@api",
    ]);
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let rejected = command.output().await.unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("--bearer-file"));
}

/// A paid backend declared in TOML takes `MODEL@NAME` like any other backend:
/// its route renders for the backend's evaluator and buys from its provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declared_paid_backend_serves_a_model_package_without_hand_written_routes() {
    let root = tempfile::tempdir().unwrap();
    let cli = Cli::new(root.path(), "buyer", FRIEND_PASSKEY);
    let seller = hellas_sdk::identity::load_or_create(&root.path().join("seller")).unwrap();
    let provider = hellas_sdk::client::ProviderAddress::of(&seller.enrollment).unwrap();
    let model = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../client/src/model/package/mini-qwen3.gguf")
        .canonicalize()
        .unwrap();
    let evaluator =
        hellas_client::model::evaluator(hellas_client::model::GpuDialect::Hip, "gfx1151");
    let config = root.path().join("buyer.toml");
    std::fs::write(
        &config,
        toml::to_string(&json!({
            "models": [format!("{}@shop", model.display())],
            "listeners": {"api": {"kind": "http", "bind": "127.0.0.1:0"}},
            "backends": {"shop": {
                "kind": "paid", "max_in_flight": 2, "provider": provider.to_string(),
                "addresses": ["127.0.0.1:9"], "max_price": 20, "evaluator": evaluator,
            }},
        }))
        .unwrap(),
    )
    .unwrap();
    let mut process = cli.spawn(
        &[
            "gateway",
            "--config",
            string(&config),
            "--wrap",
            "sh",
            "--",
            "-c",
            "printf 'gateway listening on %s\\n' \"$ANTHROPIC_BASE_URL\"; exec cat",
        ],
        "paid-gateway.log",
    );
    process.wait_for("gateway listening on ").await;
    let log = std::fs::read_to_string(&process.log).unwrap();
    let row = log
        .lines()
        .find(|line| line.contains("\tshop\t"))
        .unwrap_or_else(|| panic!("no paid route: {log}"));
    assert!(
        row.starts_with("mini-qwen3\ttext\tPOST /v1/") && row.contains("\tshop\tUp\t0/2\t"),
        "{row}"
    );
    assert!(row.ends_with("\tcompute\t20"), "{row}");
    process.stop().await;
}

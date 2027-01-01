use super::*;
use clap::Parser as _;
use hellas_auth::ProducerSigningKey;
use hellas_private::Durability::Crash;
use hellas_private::StoreLocation;

#[test]
fn a_mixed_quote_signs_the_requested_http_product() {
    use hellas_rpc::{
        FetchContract,
        fetch::FetchTarget,
        protocol::invocation::{Admission, fetch::FetchRoutePolicy},
    };
    let grant = hellas_authority::test_support::policy();
    let request = hellas_authority::test_support::http_body(
        grant.http().unwrap(),
        hellas_authority::test_support::PROPOSAL_BODY,
    );
    let mut policy = grant.invocation_policy;
    let Admission::Fetch { mut admission } = policy.admissions[0].clone() else {
        unreachable!()
    };
    admission.resource = None;
    admission.route = FetchRoutePolicy::open_fetch(false, Vec::new());
    policy.admissions.push(Admission::Fetch { admission });
    let quote = |request, product: FetchProductArgs| {
        quoted_fetch_job(
            &policy,
            &FetchContract::http().unwrap(),
            request,
            &product,
            false,
            20,
            Assurance::ProducerSigned,
        )
    };
    let error = quote(request.clone(), FetchProductArgs::default())
        .err()
        .expect("overlapping products require a choice")
        .to_string();
    assert!(
        error.contains("--generic")
            && error.contains(&format!("--fetch-resource {}", grant.resource))
    );
    let mut elsewhere = request.clone();
    elsewhere.url = "https://other.example/file".into();
    let job = quote(elsewhere, FetchProductArgs::default()).unwrap();
    assert!(matches!(
        job.input(),
        JobInput::Fetch {
            target: FetchTarget::Generic,
            ..
        }
    ));
    for (product, expected) in [
        (fetch_args(&["--generic"]).product, FetchTarget::Generic),
        (
            fetch_args(&["--fetch-resource", &grant.resource.to_string()]).product,
            FetchTarget::Resource {
                resource: grant.resource,
                operation: 0,
            },
        ),
    ] {
        let job = quote(request.clone(), product).unwrap();
        let JobInput::Fetch { target, .. } = job.input() else {
            unreachable!()
        };
        assert_eq!(*target, expected);
        job.input().admits(&policy, false).unwrap();
    }
}

#[test]
fn grant_execution_requires_explicit_access_and_refuses_paid_options() {
    let base = ["hellas", "transact", "--job", "job"];
    let grant = ["--access", "shared.access"];
    let parse = |extra: &[&str]| {
        crate::Cli::try_parse_from(base.iter().chain(grant.iter()).chain(extra.iter()).copied())
    };
    assert!(parse(&[]).is_ok());
    for extra in [
        &["--settle"][..],
        &["--buy-again"],
        &["--max-payment-blocks", "100"],
        &["--max-close-window", "10"],
        &["--max-horizon-blocks", "10"],
        &["--max-funding", "10"],
        &["--max-deposit", "10"],
        &["--min-provider-violation-penalty", "10"],
        &["--max-miss-penalty", "2"],
        &["--min-filing-blocks", "4"],
        &["--min-response-wait", "1s"],
        &["--allow-uncovered-deposit"],
        &["--validator", "ws://localhost"],
        &["--address", "127.0.0.1:1"],
    ] {
        assert!(parse(extra).is_err(), "{extra:?}");
    }
    assert!(parse(&["--work-profile", "profile.json"]).is_err());
    let resource = hellas_auth::Digest::hash(b"selected resource").to_string();
    assert!(parse(&["--resource", &resource]).is_ok());
    let provider = provider();
    assert!(parse(&["--provider", &provider]).is_ok());
}

#[tokio::test]
async fn an_unknown_work_method_explains_the_release_mismatch() {
    let context = hellas_channel::test_support::context();
    let status = hellas_wire::WireStatus::unimplemented("unknown method_id 0x12345678");
    let error = ExecutionError::Grant(hellas_sdk::grant_client::GrantClientError::Wire(status));
    let result: crate::commands::CliResult<()> =
        bounded(&context, None, async |_| Err(error.into())).await;
    let message = format!("{:#}", result.unwrap_err());
    assert!(message.contains("incompatible Hellas release"), "{message}");
    assert!(message.contains("0x12345678"), "{message}");
}

#[tokio::test]
async fn an_expired_command_closes_the_endpoint_it_bound() {
    let root = tempfile::tempdir().unwrap();
    let identity = hellas_sdk::identity::load_or_create(&root.path().join("identity")).unwrap();
    let chain = hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet);
    let owner = hellas_kernel::SoftPasskey::from_secret_scalar([7; 32]).unwrap();
    let context = Context::new(
        &identity,
        Some(&owner),
        &StoreLocation::for_test(root.path()),
        &chain,
        hellas_channel::test_support::context(),
    )
    .unwrap();
    let endpoint = context.paid_endpoint().await.unwrap();
    let result: crate::commands::CliResult<()> = context
        .command(bounded(
            &context.context,
            Some(Duration::ZERO),
            async |deadline| within(&context.context, deadline, std::future::pending()).await,
        ))
        .await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .starts_with("exceeded --timeout")
    );
    assert!(endpoint.is_closed());
}

#[tokio::test]
async fn repurchase_uses_a_new_attempt_and_missing_records_do_not_reexecute() {
    let request = fetch_args(&[]).request().unwrap();
    let job = Job::fetch(
        hellas_rpc::fetch::FetchTarget::Generic,
        20,
        hellas_rpc::FetchContract::http().unwrap(),
        "http".into(),
        "request".into(),
        serde_json::to_vec(&request).unwrap(),
        Assurance::ProducerSigned,
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    let config = hellas_sdk::work_config::WorkConfig::for_chain(
        hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet),
        &StoreLocation::from_home(root.path(), Crash),
    )
    .unwrap();
    let passkey = hellas_kernel::SoftPasskey::from_secret_scalar([1; 32]).unwrap();
    let owner = hellas_auth::authority::PrincipalId::from_public_key(hellas_auth::PublicKey::P256(
        passkey.party_key().to_bytes(),
    ))
    .unwrap();
    let path = PaidAttemptPath::new(&config, provider().parse().unwrap(), owner, job.digest());
    let pointer = path.as_path().with_extension("latest");
    drop(select_attempt(&path, &job, false).await.unwrap());
    let first = std::fs::read_to_string(&pointer).unwrap();
    drop(select_attempt(&path, &job, false).await.unwrap());
    assert_eq!(std::fs::read_to_string(&pointer).unwrap(), first);
    std::fs::remove_file(&pointer).unwrap();
    assert!(select_attempt(&path, &job, false).await.is_err());
    std::fs::write(&pointer, &first).unwrap();
    drop(select_attempt(&path, &job, true).await.unwrap());
    let second = std::fs::read_to_string(&pointer).unwrap();
    assert_ne!(first, second);
    assert!(
        path.as_path()
            .parent()
            .unwrap()
            .join(format!("{}.{}.json", job.digest(), first))
            .exists()
    );
    let second_path =
        path.as_path()
            .parent()
            .unwrap()
            .join(format!("{}.{}.json", job.digest(), second));
    std::fs::remove_file(second_path).unwrap();
    assert!(select_attempt(&path, &job, false).await.is_err());
    assert_eq!(std::fs::read_to_string(&pointer).unwrap(), second);
}

fn node() -> iroh::EndpointId {
    iroh::SecretKey::from_bytes(&[7; 32]).public()
}

fn provider() -> String {
    hellas_sdk::client::ProviderAddress {
        enrollment: hellas_rpc::ContentId::from_bytes([9; 32]),
        node: node(),
    }
    .to_string()
}

fn fetch_args(extra: &[&str]) -> FetchArgs {
    let id = provider();
    let mut args = vec![
        "hellas",
        "fetch",
        "https://example.test/path",
        "--provider",
        &id,
        "--pay",
        "20",
    ];
    if !extra.contains(&"--max-response-bytes") {
        args.extend(["--max-response-bytes", "4096"]);
    }
    if !extra.contains(&"--contract") {
        args.extend(["--contract", "http"]);
    }
    args.extend_from_slice(extra);
    let crate::Commands::Job(crate::commands::transact::JobCommand::Fetch(args)) =
        crate::Cli::try_parse_from(args).unwrap().command
    else {
        panic!("Fetch");
    };
    args
}

#[test]
fn provider_is_named_only_by_its_enrollment_and_node() {
    let id = provider();
    let p: Provider = id.parse().unwrap();
    assert_eq!(p.address.to_string(), id);
    assert!(p.addresses.is_empty());
    let node = node().to_string();
    for invalid in [node.clone(), format!("{node}@127.0.0.1:1234")] {
        for command in [
            &["hellas", "transact", "--settle", "--provider", &invalid][..],
            &["hellas", "transact", "--job", "job", "--provider", &invalid],
            &[
                "hellas",
                "fetch",
                "https://example.test",
                "--pay",
                "1",
                "--contract",
                "http",
                "--provider",
                &invalid,
            ],
            &[
                "hellas",
                "run",
                "--source",
                "s",
                "--entry",
                "e",
                "--provider",
                &invalid,
            ],
        ] {
            let error = crate::Cli::try_parse_from(command)
                .err()
                .expect("node ID alone");
            assert!(
                error.to_string().contains("ENROLLMENT_ID@NODE_ID"),
                "{command:?}: {error}"
            );
        }
    }
    assert!(format!("{id}@not-an-address").parse::<Provider>().is_err());
}

#[test]
fn command_shapes_require_a_job_or_settlement_and_remove_paid_work() {
    let id = provider();
    assert!(crate::Cli::try_parse_from(["hellas", "transact", "--provider", &id]).is_err());
    assert!(
        crate::Cli::try_parse_from(["hellas", "transact", "--provider", &id, "--settle"]).is_ok()
    );
    assert!(
        crate::Cli::try_parse_from([
            "hellas",
            "transact",
            "--provider",
            &id,
            "--settle",
            "-o",
            "out"
        ])
        .is_err()
    );
    assert!(crate::Cli::try_parse_from(["hellas", "paid-work", "--help"]).is_err());
    for invalid in ["0s", "300", "18446744073709551615m"] {
        assert!(
            crate::Cli::try_parse_from([
                "hellas",
                "transact",
                "--provider",
                &id,
                "--job",
                "job",
                "--timeout",
                invalid
            ])
            .is_err()
        );
    }
    let p: Provider = format!("{id}@127.0.0.1:1234").parse().unwrap();
    assert_eq!(p.address.to_string(), id);
    assert_eq!(
        p.addresses,
        vec!["127.0.0.1:1234".parse::<SocketAddr>().unwrap()]
    );
    assert!(fetch_args(&[]).client.timeout.is_none());
}

#[test]
fn fetch_runs_only_under_a_contract_the_buyer_names() {
    let id = provider();
    let error = crate::Cli::try_parse_from([
        "hellas",
        "fetch",
        "https://example.test/path",
        "--provider",
        &id,
        "--pay",
        "20",
    ])
    .err()
    .expect("a Fetch without a named contract");
    assert!(error.to_string().contains("--contract"), "{error}");
    assert_eq!(
        fetch_args(&[]).contract().unwrap(),
        hellas_rpc::FetchContract::http().unwrap()
    );
    let root = tempfile::tempdir().unwrap();
    let http = root.path().join("http.json");
    std::fs::write(
        &http,
        serde_json::to_vec(&hellas_rpc::FetchContract::http().unwrap()).unwrap(),
    )
    .unwrap();
    let http = http.display().to_string();
    assert_eq!(
        fetch_args(&["--contract", &http]).contract().unwrap(),
        hellas_rpc::FetchContract::http().unwrap()
    );
    let missing = root.path().join("missing.json").display().to_string();
    assert!(fetch_args(&["--contract", &missing]).contract().is_err());
}

#[tokio::test]
async fn helper_and_hand_written_folder_produce_identical_signed_input() {
    let args = fetch_args(&[]);
    let request = args.request().unwrap();
    let contract = hellas_rpc::FetchContract::http().unwrap();
    let helper = Job::fetch(
        hellas_rpc::fetch::FetchTarget::Generic,
        20,
        contract.clone(),
        "http".into(),
        "request".into(),
        serde_json::to_vec(&request).unwrap(),
        Assurance::ProducerSigned,
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    // Deliberately write the public format independently of Job::save.
    std::fs::write(
        root.path().join("contract.json"),
        serde_json::to_vec(&contract).unwrap(),
    )
    .unwrap();
    std::fs::write(
        root.path().join("request.json"),
        serde_json::to_vec(&request).unwrap(),
    )
    .unwrap();
    std::fs::write(
        root.path().join("job.toml"),
        format!(
            r#"format = "hellas.job.v1"
[application]
evaluator = "{}"
adaptor = "{}"
[payment]
price = 20
[fetch]
target = "generic"
contract = "contract.json"
service = "http"
method = "request"
request = "request.json"
assurance = "producer-signed"
"#,
            contract.manifest().application().evaluator(),
            contract.manifest().application().adaptor()
        ),
    )
    .unwrap();
    let raw = Job::load(root.path()).await.unwrap();
    let key = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
    assert_eq!(raw.digest(), helper.digest());
    let runner = ProducerSigningKey::from_secret_bytes([0x22; 32])
        .unwrap()
        .public_key();
    let policy = hellas_rpc::protocol::invocation::InvocationPolicy {
        admissions: vec![hellas_rpc::protocol::invocation::Admission::Fetch {
            admission: hellas_rpc::protocol::invocation::fetch::FetchAdmission {
                resource: None,
                contract: contract.clone(),
                route: hellas_rpc::protocol::invocation::fetch::FetchRoutePolicy::open_fetch(
                    false,
                    vec![],
                ),
                limits: hellas_rpc::protocol::invocation::fetch::FetchLimits {
                    max_request_body_bytes: 65536,
                    max_output_events: 64,
                    max_spool_bytes: 65536,
                    max_encoded_result_frame: 65536,
                    max_encoded_prepared_input: 65536,
                },
            },
        }],
        limits: hellas_rpc::protocol::invocation::Limits {
            max_upload_bytes: 65536,
            max_output_bytes: 65536,
            max_steps: 1,
            execution_timeout_ms: 60_000,
        },
    };
    assert_eq!(
        raw.prepare(&key, [9; 32], runner, &policy)
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        helper
            .prepare(&key, [9; 32], runner, &policy)
            .unwrap()
            .canonical_bytes()
            .unwrap()
    );
}

#[test]
fn fetch_body_and_headers_are_bounded_and_validated_before_signing() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("body");
    std::fs::write(&file, [0, 255, 4]).unwrap();
    let args = fetch_args(&[
        "-X",
        "POST",
        "-H",
        "Content-Type: application/octet-stream",
        "--data",
        &format!("@{}", file.display()),
    ]);
    assert_eq!(args.request().unwrap().body().unwrap(), [0, 255, 4]);
    assert!(fetch_args(&["-H", "broken"]).request().is_err());
    assert!(fetch_args(&["--data", "literal"]).request().is_err());
    assert!(fetch_args(&["-H", "Host: forbidden"]).request().is_err());
    assert!(
        fetch_args(&["--max-response-bytes", "0"])
            .request()
            .is_err()
    );
}

/// A response the buyer's signed cap cut off is still paid for: its saved
/// output is the delivered body prefix, not a decode error.
#[test]
fn a_capped_response_saves_the_body_prefix_it_paid_for() {
    use base64::Engine as _;
    use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent};
    let args = fetch_args(&[]);
    let job = Job::fetch(
        hellas_rpc::fetch::FetchTarget::Generic,
        20,
        hellas_rpc::FetchContract::http().unwrap(),
        "http".into(),
        "request".into(),
        serde_json::to_vec(&args.request().unwrap()).unwrap(),
        Assurance::ProducerSigned,
    )
    .unwrap();
    let event = |event| {
        hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(
            event,
        )))
        .unwrap()
    };
    let chunk = |bytes: &[u8]| {
        event(HttpResponseEvent::Body {
            base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        })
    };
    let head = event(HttpResponseEvent::Head {
        dropped_non_ascii: false,
        status: 200,
        headers: vec![("content-type".into(), "text/plain".into())],
    });
    let terminal =
        hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length).unwrap();
    let mut output = hellas_rpc::protocol::invocation::fetch::output(
        &[head, chunk(b"first "), chunk(b"second")],
        &terminal,
    )
    .unwrap();
    output.outcome = Outcome::Failed(FailureReason::CallerLimit);
    let completed = Completed {
        transcript: vec![],
        output,
        work_id: hellas_auth::Digest::from_bytes([4; 32]),
        provider_key: ProducerSigningKey::from_secret_bytes([8; 32])
            .unwrap()
            .public_key(),
        paid: Some(hellas_sdk::execution::PaidReceipt {
            price: 20,
            channel_id: hellas_auth::Digest::from_bytes([3; 32]),
            setup_id: hellas_channel::model::bundle::SetupId::from_bytes([1; 32]),
            settled: None,
        }),
        live: None,
    };
    assert!(is_cut(&job, &completed));
    let directory = tempfile::tempdir().unwrap();
    save_outputs(directory.path(), &job, &completed, &provider()).unwrap();
    assert_eq!(
        std::fs::read(directory.path().join("output-0000")).unwrap(),
        b"first second"
    );
    let result: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.path().join("result.json")).unwrap())
            .unwrap();
    assert_eq!(result["paid"], 20);
}

#[test]
fn output_claims_only_provider_signature_and_job_binding() {
    let args = fetch_args(&[]);
    let job = Job::fetch(
        hellas_rpc::fetch::FetchTarget::Generic,
        20,
        hellas_rpc::FetchContract::http().unwrap(),
        "http".into(),
        "request".into(),
        serde_json::to_vec(&args.request().unwrap()).unwrap(),
        Assurance::ProducerSigned,
    )
    .unwrap();
    let result = Completed {
        transcript: vec![],
        output: hellas_rpc::protocol::invocation::output::InvocationOutput {
            outcome: hellas_rpc::protocol::invocation::output::Outcome::Succeeded,
            artifacts: vec![],
            metadata: hellas_rpc::JsonBytes(vec![]),
        },
        work_id: hellas_auth::Digest::from_bytes([4; 32]),
        provider_key: ProducerSigningKey::from_secret_bytes([8; 32])
            .unwrap()
            .public_key(),
        paid: Some(hellas_sdk::execution::PaidReceipt {
            price: 20,
            channel_id: hellas_auth::Digest::from_bytes([3; 32]),
            setup_id: hellas_channel::model::bundle::SetupId::from_bytes([1; 32]),
            settled: None,
        }),
        live: None,
    };
    let address = args.client.paid_provider().unwrap().address.to_string();
    let output = wording(&address, &job, &result);
    assert_eq!(
        output.lines().nth(1),
        Some(
            "Hellas did not re-run this job. The signature shows who answered, not that the answer is right."
        )
    );
    assert!(output.starts_with(&format!(
        "signed by provider {} and matches this job {}",
        provider(),
        job.digest()
    )));
    assert!(output.contains("paid 20 · work "));
    for forbidden in ["verified", "correct"] {
        assert!(!output.to_lowercase().contains(forbidden), "{output}");
    }
}

#[tokio::test]
async fn run_writes_one_call_job_that_transact_loads_unchanged() {
    use hellas_rpc::protocol::invocation::compute::*;
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("increment.hex");
    let input = root.path().join("data.bin");
    std::fs::write(&source, b"source bytes").unwrap();
    std::fs::write(&input, [1, 2, 3]).unwrap();
    let (source, input, id) = (
        source.display().to_string(),
        input.display().to_string(),
        provider(),
    );
    let crate::Commands::Job(crate::commands::transact::JobCommand::Run(args)) =
        crate::Cli::try_parse_from([
            "hellas",
            "run",
            "--provider",
            &id,
            "--assurance",
            "apple-app-attest",
            "--require-apple-app-id",
            "TEAM123456.app",
            "--require-apple-cdhash",
            &"ab".repeat(32),
            "--source",
            &source,
            "--entry",
            "increment",
            "--arg",
            "u64:41",
            "--input",
            &input,
            "--arg",
            "input:data.bin",
            "--returns",
            "u64",
            "--returns",
            "buffer:16",
            "--pay",
            "20",
        ])
        .unwrap()
        .command
    else {
        panic!("run");
    };
    assert!(args.client.timeout.is_none());
    let job = args
        .program
        .job(
            20,
            hellas_rpc::protocol::invocation::compute::EVALUATOR.into(),
        )
        .await
        .unwrap();
    let job = args.client.apply_requirements(job).unwrap();
    let folder = root.path().join("job");
    job.save(&folder).await.unwrap();
    let loaded = Job::load(&folder).await.unwrap();
    assert_eq!(loaded.digest(), job.digest());
    assert_eq!(loaded.assurance(), Assurance::AppleAppAttest);
    assert_eq!(
        loaded.require_apple_app_id,
        args.client.require_apple_app_id
    );
    assert_eq!(
        loaded.require_apple_cdhash,
        args.client.require_apple_cdhash
    );
    let JobInput::Compute {
        plan,
        inputs,
        environment,
        ..
    } = loaded.input()
    else {
        panic!("compute job");
    };
    assert_eq!(environment.sources.len(), 1);
    assert_eq!(inputs[0].name, "data.bin");
    let slots = ["output-0000", "output-0001"];
    assert_eq!(
        plan,
        &Plan {
            calls: vec![Call {
                entry: "increment".into(),
                args: vec![
                    Arg::U64(41),
                    Arg::Input {
                        object: "data.bin".into()
                    }
                ],
                bind: slots.iter().map(|s| Bind::Name((*s).into())).collect(),
            }],
            step: None,
            outputs: vec![
                Declared {
                    slot: slots[0].into(),
                    kind: OutputKind::Scalar(ValueKind::U64)
                },
                Declared {
                    slot: slots[1].into(),
                    kind: OutputKind::Buffer { max_bytes: 16 }
                },
            ],
        }
    );
}

#[tokio::test]
async fn truncated_transcription_never_reaches_stdout() {
    use hellas_client::model::{GpuDialect, evaluator};
    use hellas_rpc::protocol::invocation::Artifact;

    let model = Path::new(env!("CARGO_MANIFEST_DIR")).join("../client/src/model/whisper/mini");
    let package = ModelPackage::open(&model, &evaluator(GpuDialect::Hip, "gfx1151"))
        .await
        .unwrap();
    let output = InvocationOutput {
        outcome: Outcome::Succeeded,
        artifacts: vec![Artifact::new(
            "transcription",
            "catena.bytes.v1",
            [2u64, 5, 0, 0, 1, 0, 0]
                .into_iter()
                .flat_map(u64::to_le_bytes)
                .collect(),
        )],
        metadata: hellas_rpc::JsonBytes(vec![]),
    };
    let error = show_model_output(&package, &output, |_| panic!("printed partial text"))
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "transcription reached the token limit; retry a shorter recording"
    );
}

#[test]
fn execution_helpers_choose_payment_or_an_imported_offer() {
    let provider = provider();
    for helper in [
        vec!["run", "--source", "program.hex", "--entry", "main"],
        vec!["image", "--model", "model", "--prompt", "fox"],
        vec!["transcribe", "--model", "model", "--audio", "speech.wav"],
        vec!["text", "--model", "model.gguf", "--prompt", "hello"],
        vec!["fetch", "https://example.test", "--contract", "http"],
    ] {
        let mut base = vec!["hellas"];
        base.extend(helper);
        let parse = |flags: &[&str]| {
            crate::Cli::try_parse_from(base.iter().copied().chain(flags.iter().copied()))
        };
        assert!(parse(&[]).is_err());
        assert!(parse(&["--pay", "20"]).is_err());
        assert!(parse(&["--pay", "20", "--provider", &provider]).is_ok());
        assert!(parse(&["--pay", "0", "--provider", &provider]).is_err());
        assert!(parse(&["--payment", "20", "--provider", &provider]).is_err());
        assert!(parse(&["--access", "box.access"]).is_ok());
        assert!(parse(&["--access", "box.access", "--provider", &provider]).is_ok());
        assert!(parse(&["--pay", "20", "--access", "box.access"]).is_err());
        assert!(parse(&["--access", "box.access", "--buy-again"]).is_err());
        // Local execution exists only in the compute build.
        assert_eq!(parse(&["--local"]).is_ok(), cfg!(feature = "compute"));
        assert!(parse(&["--local", "--access", "box.access"]).is_err());
        assert!(parse(&["--local", "--provider", &provider]).is_err());
        assert!(parse(&["--local", "--backend", "renderer"]).is_err());
    }
}

#[test]
fn paid_commands_require_a_provider_before_opening_chain_state() {
    for args in [
        vec!["hellas", "transact", "--job", "job"],
        vec!["hellas", "transact", "--settle"],
        vec![
            "hellas",
            "fetch",
            "https://example.test",
            "--contract",
            "http",
            "--pay",
            "20",
        ],
    ] {
        let error = crate::Cli::try_parse_from(args)
            .err()
            .expect("missing paid provider");
        assert!(error.to_string().contains("--provider"), "{error}");
    }
}

#[test]
fn multiple_policy_offers_require_and_honor_explicit_resource_selection() {
    let first = hellas_authority::test_support::policy();
    let mut second = first.clone();
    second.resource = ResourceId(hellas_auth::Digest::hash(b"second resource"));
    let policies = [first, second];
    assert!(select_policy(&policies, None).is_err());
    assert_eq!(
        select_policy(&policies, Some(policies[1].resource))
            .unwrap()
            .resource,
        policies[1].resource
    );
    assert!(
        select_policy(
            &policies,
            Some(ResourceId(hellas_auth::Digest::hash(b"absent")))
        )
        .is_err()
    );
    assert!(select_policy(&[], None).is_err());
    assert_eq!(
        select_policy(&policies[..1], None).unwrap().resource,
        policies[0].resource
    );
}

#[test]
fn fetch_selects_transport_from_the_parsed_scheme_and_rejects_plaintext_tls_flags() {
    for url in ["http://example.test/path", "HTTP://example.test/path"] {
        let mut args = fetch_args(&[]);
        args.url = url.into();
        assert!(args.request().unwrap().tls.is_none());
        args.spki_sha256 = vec!["00".repeat(32)];
        assert!(args.request().is_err());
    }
    assert!(fetch_args(&[]).request().unwrap().tls.is_some());
}

#[cfg(unix)]
#[tokio::test]
async fn media_output_to_a_stalled_pipe_obeys_the_deadline() {
    use std::os::unix::ffi::OsStrExt as _;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("image.png");
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `name` is a valid C string for the whole call.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let save = save_media(path.clone(), b"png".to_vec());
    let (entered, started) = std::sync::mpsc::channel();
    let sink = Box::new(move || {
        let _ = entered.send(());
        save()
    });
    let context = hellas_channel::test_support::context();
    let error = bounded(
        &context,
        Some(Duration::from_millis(100)),
        async |deadline| within(&context, deadline, show(sink)).await,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("exceeded --timeout"), "{error}");
    // Opening the reader releases the shared output thread. A slow thread
    // instead skips the abandoned sink, and nothing will ever open the pipe.
    if started.recv().is_ok() {
        assert_eq!(std::fs::read(&path).unwrap(), b"png");
    }
}

use super::*;
use clap::Parser as _;
use hellas_auth::ProducerSigningKey;
use hellas_authority::test_support as grant;
use hellas_channel::test_support::channel as fx;
use hellas_fetch::http::HttpFetchRequest;
use hellas_private::StoreLocation;
use hellas_rpc::{
    FetchContract,
    protocol::invocation::{Admission, fetch::FetchRoutePolicy, output::InvocationOutput},
};

fn generic_policy(mut policy: InvocationPolicy) -> InvocationPolicy {
    let Admission::Fetch { admission } = &mut policy.admissions[0] else {
        unreachable!()
    };
    admission.resource = None;
    admission.route = FetchRoutePolicy::open_fetch(false, vec![]);
    policy
}

// Only fixed command words are split. Paths and other values stay single arguments.
fn parse(base: &str, extra: &[&str]) -> Result<crate::Cli, clap::Error> {
    crate::Cli::try_parse_from(
        ["hellas"]
            .into_iter()
            .chain(base.split_ascii_whitespace())
            .chain(extra.iter().copied()),
    )
}

fn command(base: &str, extra: &[&str]) -> JobCommand {
    let crate::Commands::Job(job) = parse(base, extra).unwrap().command else {
        panic!("{base}")
    };
    job
}

fn transact_args(args: &[&str]) -> TransactArgs {
    let JobCommand::Transact(args) = command("transact", args) else {
        unreachable!()
    };
    args
}

#[tokio::test]
async fn a_mixed_quote_signs_the_requested_http_product() {
    let grant = grant::policy();
    let request = grant::http_body(grant.http().unwrap(), grant::PROPOSAL_BODY);
    let mut policy = grant.invocation_policy;
    policy
        .admissions
        .extend(generic_policy(policy.clone()).admissions);
    let quote = async |request, product: FetchProductArgs| {
        let contract = FetchContract::http().unwrap();
        fetch_job(
            contract,
            request,
            &product,
            false,
            Assurance::ProducerSigned,
        )(Some(&policy), 20, None)
        .await
    };
    let error = quote(request.clone(), FetchProductArgs::default())
        .await
        .err()
        .expect("overlapping products require a choice")
        .to_string();
    assert!(
        error.contains("--generic")
            && error.contains(&format!("--fetch-resource {}", grant.resource))
    );
    let mut elsewhere = request.clone();
    elsewhere.url = "https://other.example/file".into();
    for (request, product, expected) in [
        (elsewhere, FetchProductArgs::default(), FetchTarget::Generic),
        (
            request.clone(),
            fetch_args(&["--generic"]).product,
            FetchTarget::Generic,
        ),
        (
            request,
            fetch_args(&["--fetch-resource", &grant.resource.to_string()]).product,
            FetchTarget::Resource {
                resource: grant.resource,
                operation: 0,
            },
        ),
    ] {
        let job = quote(request, product).await.unwrap();
        let JobInput::Fetch { target, .. } = job.input() else {
            unreachable!()
        };
        assert_eq!(*target, expected);
        job.input().admits(&policy, false).unwrap();
    }
}

#[test]
fn grant_execution_requires_explicit_access_and_refuses_paid_options() {
    let parse = |extra: &[&str]| parse("transact --job job --access shared.access", extra);
    assert!(parse(&[]).is_ok());
    for extra in [
        &["--settle"][..],
        &["--work-profile", "profile.json"],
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
    let resource = hellas_auth::Digest::hash(b"selected resource").to_string();
    assert!(parse(&["--resource", &resource]).is_ok());
    let provider = provider();
    assert!(parse(&["--provider", &provider]).is_ok());
}

#[tokio::test]
async fn an_unknown_work_method_explains_the_release_mismatch() {
    let context = hellas_channel::test_support::context();
    let status = hellas_wire::WireStatus::unimplemented("unknown method_id 0x12345678");
    let error = ExecutionError::Grant(hellas_client::grant::GrantClientError::Wire(status));
    let result: crate::commands::CliResult<()> =
        bounded(&context, None, async |_| Err(error.into())).await;
    let message = format!("{:#}", result.unwrap_err());
    assert!(message.contains("incompatible Hellas release"), "{message}");
    assert!(message.contains("0x12345678"), "{message}");
}

#[tokio::test]
async fn an_expired_command_closes_the_endpoint_it_bound() {
    let root = tempfile::tempdir().unwrap();
    let context = home(root.path(), Some([7; 32]));
    let endpoint = context.paid_endpoint().await.unwrap();
    let result: crate::commands::CliResult<()> = context
        .command(bounded(
            &context.context,
            Some(Duration::ZERO),
            async |limits| limits.step(std::future::pending()).await,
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

/// A stop or deadline already reached lets no further step begin.
#[tokio::test]
async fn an_interrupted_command_starts_no_selection() {
    let context = hellas_channel::test_support::context();
    let stopped = futures::FutureExt::boxed(std::future::ready(()));
    for (deadline, stop, expected) in [
        (None, stopped, "interrupted"),
        (
            Some(context.current()),
            Box::pin(std::future::pending()),
            "deadline",
        ),
    ] {
        let limits = Limits {
            context: &context,
            deadline,
            stop: hellas_sdk::node::stop_on(stop),
        };
        let selection = async { panic!("selected") };
        let error = limits.step::<()>(selection).await.unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    }
}

/// The second of two helpers waits, then continues what the first bought. It
/// never quotes: this provider cannot be reached.
#[tokio::test]
async fn a_helper_waits_for_another_and_continues_its_job() {
    let args = fetch_args(&[]);
    let request = args.request().unwrap();
    let root = tempfile::tempdir().unwrap();
    let context = home(root.path(), Some([1; 32]));
    let assurance = Assurance::ProducerSigned;
    let target = args
        .target
        .resolve(&args.client, &context, 30, assurance, &Default::default())
        .await
        .unwrap();
    let [digest, other_digest] = [b"asked", b"other"].map(|asked| hash_tuple("test", &[asked]));
    let pointer = |digest| {
        let file = request_file(&context.chain, &target, None, digest);
        (file.unwrap().unwrap(), digest)
    };
    let (pointer, other_pointer) = (pointer(digest), pointer(other_digest));
    let helper = async |timeout| {
        let FetchArgs {
            mut client,
            product,
            target,
            ..
        } = fetch_args(&[]);
        client.timeout = Some(timeout);
        let contract = FetchContract::http().unwrap();
        let asked = Asked::Fetch {
            digest,
            contract: contract.clone(),
            request: request.clone().into(),
            product: FetchProduct::Any,
            default_cap: false,
        };
        let build = fetch_job(contract, request.clone(), &product, false, assurance);
        let shown = |_: &Job, _: &Completed, _: &str| unreachable!();
        let ran = run_quoted(
            &client,
            target,
            &context,
            Some(20),
            None,
            asked,
            build,
            true,
            |_| None,
            shown,
        );
        ran.await.unwrap_err().to_string()
    };
    let publish = async |request: &HttpFetchRequest, pointer| {
        let input = request_job(request).input().clone();
        let job = Job::from_input(30, input).unwrap();
        let saved = args
            .client
            .save_job(&context.chain, job, None, Some(pointer));
        saved.await.unwrap().0
    };

    let owned = own_request(&context.chain, &pointer.0).await.unwrap();
    let error = helper(Duration::from_millis(200)).await;
    assert!(error.starts_with("exceeded --timeout"), "{error}");
    let first = async {
        context.context.sleep(Duration::from_millis(300)).await;
        let job = publish(&request, &pointer).await;
        let Target::Paid(paid) = &target else {
            unreachable!()
        };
        let selected = context
            .node()
            .select_paid(paid, &job, PurchaseIntent::ContinueOrStart);
        selected.await.unwrap();
        drop(owned);
    };
    let ((), error) = tokio::join!(first, helper(Duration::from_secs(20)));
    assert!(error.contains("at 30, above --pay 20"), "{error}");

    // A request file naming another request's job is refused, never followed.
    let mut other = request.clone();
    other.url.push_str("/other");
    publish(&other, &pointer).await;
    let error = helper(Duration::from_secs(20)).await;
    assert!(error.contains("does not match this request"), "{error}");
    // Nor one bound to other terms, such as a body its resource rewrote.
    publish(&request, &other_pointer).await;
    std::fs::copy(&other_pointer.0, &pointer.0).unwrap();
    let error = helper(Duration::from_secs(20)).await;
    assert!(error.contains("does not match this request"), "{error}");
    context.close().await;
}

#[test]
fn a_saved_fetch_answers_only_its_own_product_and_generic_body() {
    let request = fetch_args(&[]).request().unwrap();
    let contract = FetchContract::http().unwrap();
    let digest = hash_tuple("test", &[b"asked"]);
    let [sold, other] = [b"sold", b"else"].map(|name| ResourceId(hash_tuple("test", &[name])));
    let resource = FetchTarget::Resource {
        resource: sold,
        operation: 0,
    };
    let mut body = request.clone();
    body.body_base64 = "b3RoZXI=".into();
    use FetchProduct::{Any, Generic, Resource};
    for (product, target, sent, answers) in [
        (Any, resource, &body, true),
        (Resource(sold), resource, &body, true),
        (Resource(other), resource, &request, false),
        (Generic, resource, &request, false),
        (Generic, FetchTarget::Generic, &request, true),
        (Resource(sold), FetchTarget::Generic, &request, false),
        (Any, FetchTarget::Generic, &body, false),
    ] {
        let asked = Asked::Fetch {
            digest,
            contract: contract.clone(),
            request: request.clone().into(),
            product,
            default_cap: false,
        };
        let saved = fetch_with_target(target, sent);
        let answered = asked.became(digest, &saved).unwrap();
        assert_eq!(answered, answers, "{product:?} {target:?}");
    }
}

#[tokio::test]
async fn repurchase_uses_a_new_attempt_and_missing_records_do_not_reexecute() {
    let args = fetch_args(&[]);
    let job = request_job(&args.request().unwrap());
    let root = tempfile::tempdir().unwrap();
    let context = home(root.path(), Some([1; 32]));
    let assurance = Assurance::ProducerSigned;
    let target = args
        .target
        .resolve(&args.client, &context, 20, assurance, &Default::default())
        .await
        .unwrap();
    let Target::Paid(paid) = &target else {
        unreachable!()
    };
    let node = context.node();
    let select = async |intent| node.select_paid(paid, &job, intent).await.unwrap();
    let first = select(PurchaseIntent::ContinueOrStart).await;
    assert_eq!(select(PurchaseIntent::ContinueOrStart).await, first);
    let second = select(PurchaseIntent::BuyAgain).await;
    assert_ne!(first, second);
    assert_eq!(select(PurchaseIntent::ContinueOrStart).await, second);
    // Neither selection sent anything, and an unknown record is not work.
    let facts = node.operation(second).await.unwrap().unwrap();
    assert!(!facts.channel_bound);
    let missing = OperationId::generate().unwrap();
    assert!(node.operation(missing).await.unwrap().is_none());
    assert!(node.resume_with(missing, job.clone()).await.is_err());
    assert!(node.operation(missing).await.unwrap().is_none());
    context.close().await;
}

fn request_job(request: &HttpFetchRequest) -> Job {
    fetch_with_target(FetchTarget::Generic, request)
}

fn fetch_with_target(target: FetchTarget, request: &HttpFetchRequest) -> Job {
    Job::fetch(
        target,
        20,
        FetchContract::http().unwrap(),
        "http".into(),
        "request".into(),
        serde_json::to_vec(request).unwrap(),
        Assurance::ProducerSigned,
    )
    .unwrap()
}

/// A devnet home, with an owner passkey when it buys.
fn home(root: &Path, owner: Option<[u8; 32]>) -> Context {
    let owner = owner.map(|key| hellas_kernel::SoftPasskey::from_secret_scalar(key).unwrap());
    Context::new(
        &hellas_sdk::identity::load_or_create(&root.join("identity")).unwrap(),
        owner.as_ref(),
        &StoreLocation::for_test(root),
        &hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet),
        hellas_channel::test_support::context(),
    )
    .unwrap()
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
    let mut args = vec![&*id];
    if !extra.contains(&"--max-response-bytes") {
        args.extend(["--max-response-bytes", "4096"]);
    }
    if !extra.contains(&"--contract") {
        args.extend(["--contract", "http"]);
    }
    args.extend_from_slice(extra);
    let JobCommand::Fetch(args) =
        command("fetch https://example.test/path --pay 20 --provider", &args)
    else {
        unreachable!()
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
            "transact --settle",
            "transact --job job",
            "fetch https://example.test --pay 1 --contract http",
            "run --source s --entry e",
        ] {
            let error = parse(command, &["--provider", &invalid])
                .err()
                .expect("node ID alone");
            assert!(
                error.to_string().contains("ENROLLMENT_ID@NODE_ID"),
                "{command}: {error}"
            );
        }
    }
    assert!(format!("{id}@not-an-address").parse::<Provider>().is_err());
}

#[test]
fn command_shapes_require_a_job_or_settlement_and_remove_paid_work() {
    let id = provider();
    let transact =
        |args: &[&str]| parse("transact --provider", &[&[id.as_str()][..], args].concat());
    assert!(transact(&[]).is_err());
    assert!(transact(&["--settle"]).is_ok());
    assert!(transact(&["--settle", "-o", "out"]).is_err());
    assert!(parse("paid-work --help", &[]).is_err());
    for invalid in ["0s", "300", "18446744073709551615m"] {
        assert!(transact(&["--job", "job", "--timeout", invalid]).is_err());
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
    let error = parse(
        "fetch https://example.test/path --pay 20",
        &["--provider", &provider()],
    )
    .err()
    .expect("a Fetch without a named contract");
    assert!(error.to_string().contains("--contract"), "{error}");
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("http.json");
    let http = FetchContract::http().unwrap();
    std::fs::write(&path, serde_json::to_vec(&http).unwrap()).unwrap();
    for args in [
        fetch_args(&[]),
        fetch_args(&["--contract", path.to_str().unwrap()]),
    ] {
        assert_eq!(args.contract().unwrap(), http);
    }
    let missing = root.path().join("missing.json").display().to_string();
    assert!(fetch_args(&["--contract", &missing]).contract().is_err());
}

#[tokio::test]
async fn helper_and_hand_written_folder_produce_identical_signed_input() {
    let args = fetch_args(&[]);
    let request = args.request().unwrap();
    let contract = FetchContract::http().unwrap();
    let helper = request_job(&request);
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
    let policy = generic_policy(grant::policy().invocation_policy);
    let signed = |job: Job| {
        job.prepare(&key, [9; 32], runner, &policy)
            .unwrap()
            .canonical_bytes()
            .unwrap()
    };
    assert_eq!(signed(raw), signed(helper));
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
    for args in [
        ["-H", "broken"],
        ["--data", "literal"],
        ["-H", "Host: forbidden"],
        ["--max-response-bytes", "0"],
    ] {
        assert!(fetch_args(&args).request().is_err(), "{args:?}");
    }
}

fn paid_result(output: InvocationOutput) -> Completed {
    Completed {
        transcript: vec![],
        output,
        work_id: hellas_auth::Digest::from_bytes([4; 32]),
        provider_key: ProducerSigningKey::from_secret_bytes([8; 32])
            .unwrap()
            .public_key(),
        paid: Some(hellas_sdk::node::PaidReceipt {
            price: 20,
            channel_id: hellas_auth::Digest::from_bytes([3; 32]),
            setup_id: hellas_channel::model::bundle::SetupId::from_bytes([1; 32]),
        }),
        live: None,
    }
}

/// A response the buyer's signed cap cut off is still paid for: its saved
/// output is the delivered body prefix, not a decode error.
#[test]
fn a_capped_response_saves_the_body_prefix_it_paid_for() {
    use base64::Engine as _;
    use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent};
    let args = fetch_args(&[]);
    let job = request_job(&args.request().unwrap());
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
    let completed = paid_result(output);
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
    let job = request_job(&args.request().unwrap());
    let result = paid_result(InvocationOutput {
        outcome: Outcome::Succeeded,
        artifacts: vec![],
        metadata: hellas_rpc::JsonBytes(vec![]),
    });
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
    let JobCommand::Run(args) = command(
        "run --assurance apple-app-attest --require-apple-app-id TEAM123456.app \
        --entry increment --arg u64:41 --arg input:data.bin --returns u64 --returns buffer:16 --pay 20",
        &[
            "--provider",
            &provider(),
            "--require-apple-cdhash",
            &"ab".repeat(32),
            "--source",
            source.to_str().unwrap(),
            "--input",
            input.to_str().unwrap(),
        ],
    ) else {
        unreachable!()
    };
    assert!(args.client.timeout.is_none());
    // The request, its quoted job and its files' first contents stay one thing.
    let mut build = args.program.builder().unwrap();
    let asked = build(None, 0, Some(EVALUATOR)).await.unwrap().digest();
    std::fs::write(&source, b"other source").unwrap();
    std::fs::write(&input, [4]).unwrap();
    let job = build(None, 20, Some(EVALUATOR)).await.unwrap();
    let program = Asked::Program(EVALUATOR.into());
    assert!(program.became(asked, &job).unwrap());
    let mut build = args.program.builder().unwrap();
    let changed = build(None, 20, Some(EVALUATOR)).await.unwrap();
    assert!(!program.became(asked, &changed).unwrap());
    let chain = hellas_chain::chain_dir::ChainDir::prepare(
        &StoreLocation::for_test(root.path()),
        &hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet),
    )
    .unwrap();
    let digest = job.digest();
    let (_, folder) = args.client.save_job(&chain, job, None, None).await.unwrap();
    let loaded = Job::load(&folder).await.unwrap();
    assert_eq!(loaded.digest(), digest);
    assert_eq!(loaded.assurance(), Assurance::AppleAppAttest);
    assert_eq!(
        loaded.require_apple_app_id,
        args.client.require_apple_app_id
    );
    assert_eq!(
        loaded.require_apple_cdhash,
        args.client.require_apple_cdhash
    );
    assert_eq!(
        folder,
        chain
            .client()
            .join("jobs")
            .join(loaded.folder_digest().to_string())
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

/// One command's builder prices the same captured inputs for several sellers.
#[tokio::test]
async fn run_quoted_builder_repeats_across_policies_prices_and_evaluators() {
    use hellas_client::model::{GpuDialect, evaluator, flux::*};

    async fn repeat<T: PartialEq + std::fmt::Debug>(
        mut build: impl BuildJob,
        sellers: [(Option<&InvocationPolicy>, u64, Option<&str>); 3],
        facts: impl Fn(&Job) -> T,
        expected: [T; 3],
    ) {
        let mut digests = std::collections::BTreeSet::new();
        for ((policy, price, evaluator), expected) in sellers.into_iter().zip(expected) {
            let job = build(policy, price, evaluator).await.unwrap();
            assert_eq!((job.price(), facts(&job)), (price, expected));
            digests.insert(job.digest().to_string());
        }
        assert_eq!(digests.len(), 3);
    }

    let grant = grant::policy();
    let request = grant::http_body(grant.http().unwrap(), grant::PROPOSAL_BODY);
    let routed = grant.invocation_policy;
    let generic = generic_policy(routed.clone());
    let mut capped = generic.clone();
    let Admission::Fetch { admission } = &mut capped.admissions[0] else {
        unreachable!()
    };
    admission.limits.max_spool_bytes /= 2;
    let cap = |policy: &InvocationPolicy| {
        let Admission::Fetch { admission } = &policy.admissions[0] else {
            unreachable!()
        };
        admission
            .limits
            .http_response_cap(policy.limits.max_output_bytes)
    };
    let product = FetchProductArgs::default();
    let contract = FetchContract::http().unwrap();
    repeat(
        fetch_job(contract, request, &product, true, Assurance::ProducerSigned),
        [
            (Some(&routed), 0, None),
            (Some(&generic), 20, None),
            (Some(&capped), 30, None),
        ],
        |job| {
            let JobInput::Fetch {
                target, request, ..
            } = job.input()
            else {
                unreachable!()
            };
            let request = HttpFetchRequest::decode(request).unwrap();
            (
                matches!(target, FetchTarget::Generic),
                request.max_response_bytes,
            )
        },
        [(false, 4096), (true, cap(&generic)), (true, cap(&capped))],
    )
    .await;

    // Each dialect runs the program it would render alone, not a relabelled one.
    let model = Path::new(env!("CARGO_MANIFEST_DIR"));
    let model = model.join("../client/src/model/flux/fixture");
    let image = ModelRequest::Image(ImageRequest {
        prompt: "a red fox",
        seed: 42,
        width: 512,
        height: 512,
        steps: 4,
    });
    let sellers = [
        evaluator(GpuDialect::Hip, "gfx1151"),
        evaluator(GpuDialect::Cuda, "ampere"),
    ];
    let packages = [0, 1].map(|at| fixture(&model, &sellers[at]).unwrap());
    let mut alone = Vec::new();
    for package in &packages {
        let job = package.render_job(&image).await.unwrap();
        alone.push((job.environment, job.plan, job.inputs));
    }
    assert_ne!(alone[0].0.sources, alone[1].0.sources);
    let [hip, cuda] = [0, 1].map(|at| (sellers[at].clone(), alone[at].clone()));
    repeat(
        model_job(&packages[0], image),
        [
            (None, 0, Some(&sellers[0])),
            (Some(&generic), 20, Some(&sellers[0])),
            (None, 20, Some(&sellers[1])),
        ],
        |job| {
            let JobInput::Compute {
                evaluator,
                environment,
                plan,
                inputs,
                ..
            } = job.input()
            else {
                unreachable!()
            };
            let rendered = (environment.clone(), plan.clone(), inputs.clone());
            (evaluator.clone(), rendered)
        },
        [hip.clone(), hip, cuda],
    )
    .await;
}

#[path = "../../../../attestation/tests/fixtures/apple.rs"]
mod apple;

async fn compute_job(price: u64) -> Job {
    Job::compute(
        price,
        fx::evaluator(),
        fx::environment(),
        fx::plan(),
        vec![],
        fx::program_content().await,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn transact_flags_cannot_replace_saved_apple_pins() {
    const APP: &str = "2F53L9ZR3N.ai.hellas.app-attest-spike";
    const BUILD: &str = "320cb97347ecf28369401a21ba85553008c8d8009ae6f3bffa159a0dede1eab6";
    let other = "ab".repeat(32);
    let root = tempfile::tempdir().unwrap();
    let context = home(root.path(), Some([1; 32]));
    let enrollment = apple::enrollment();
    let provider = hellas_sdk::client::ProviderAddress::of(&enrollment).unwrap();
    let job = compute_job(20).await;
    let pinned = |app: &str, build: &str| {
        job.clone()
            .with_requirements(
                Assurance::AppleAppAttest,
                Some(vec![app.parse().unwrap()]),
                Some(vec![build.parse().unwrap()]),
            )
            .unwrap()
    };
    let transact = async |app: &str, build: &str, flags: &[&str]| {
        let job = pinned(app, build);
        let folder = root.path().join(job.folder_digest().to_string());
        job.save(&folder).await.unwrap();
        let provider = provider.to_string();
        let mut args = vec!["--provider", &provider, "--job", folder.to_str().unwrap()];
        args.extend(flags);
        run(transact_args(&args), &context).await
    };
    let mut seeded = None;
    // First a fresh purchase, then a retained result the flags alone accept.
    for replay in [false, true] {
        if replay {
            let spec = PaidTargetSpec::new(
                context.chain.clone(),
                provider,
                vec![],
                Assurance::AppleAppAttest,
                Default::default(),
                job.price(),
                Default::default(),
                None,
                None,
            );
            let spec = TargetSpec::Paid(Box::new(spec));
            let target = context.node().resolve(spec).await.unwrap();
            let enrollment = Some(enrollment.clone());
            let node = context.node();
            let seeding = node.seed_retained_paid_for_test(&target, &job, enrollment);
            seeded = Some(seeding.await.unwrap());
        }
        for (app, build, flags) in [
            (APP, &*other, ["--require-apple-cdhash", BUILD]),
            ("TEAM123456.app", BUILD, ["--require-apple-app-id", APP]),
        ] {
            let error = transact(app, build, &flags).await.unwrap_err().to_string();
            assert!(error.contains("conflict with the saved job"), "{error}");
        }
        let catalog = context.chain.client().join("operations.sqlite");
        assert_eq!(catalog.exists(), replay);
    }
    // Overlapping lists still accept what both allow. A result that could not
    // be saved is not delivered, and the next run hands it over again.
    let pins = [
        "--require-apple-cdhash",
        BUILD,
        "--require-apple-cdhash",
        &other,
    ];
    let blocked = root.path().join("identity").display().to_string();
    let reported = async || {
        let facts = context.node().operation(seeded.unwrap()).await;
        facts.unwrap().unwrap().reported
    };
    let unsaved = [&pins[..], &["--output", &blocked]].concat();
    transact(APP, BUILD, &unsaved).await.unwrap_err();
    assert!(!reported().await);
    // Neither is one whose reader stopped draining its pipe.
    let pinned = pinned(APP, BUILD);
    let mut late = transact_args(&["--settle", "--provider", &provider.to_string()]);
    late.client.settle = false;
    let mut presented = false;
    let (reader, mut writer) = std::io::pipe().unwrap();
    let error = bounded(
        &context.context,
        Some(Duration::from_secs(2)),
        async |limits| {
            let slow = |_: &Completed, _: &str| {
                presented = true;
                let stuck = move || -> crate::commands::CliResult<()> {
                    loop {
                        writer.write_all(&[0; 4096])?;
                    }
                };
                Ok(Box::new(stuck) as Sink)
            };
            run_saved(
                &late.client,
                &late.target,
                &context,
                &pinned,
                &limits,
                None,
                None,
                slow,
            )
            .await
        },
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("--timeout"), "{error:#}");
    assert!(presented && !reported().await);
    drop(reader);
    transact(APP, BUILD, &pins).await.unwrap();
    assert!(reported().await);
    context.close().await;
}

#[cfg(feature = "compute")]
#[tokio::test]
async fn local_transact_refuses_saved_apple_requirements_before_opening_content() {
    use Assurance::{AppleAppAttest, ProducerSigned};

    let root = tempfile::tempdir().unwrap();
    let context = home(root.path(), None);
    let job = compute_job(0).await;
    job.check_local_requirements().unwrap();
    let app = "TEAM123456.app".parse().unwrap();
    for (assurance, apps, builds) in [
        (AppleAppAttest, None, None),
        (ProducerSigned, Some(vec![app]), None),
        (ProducerSigned, None, Some(vec![[0xab; 32].into()])),
    ] {
        let job = job
            .clone()
            .with_requirements(assurance, apps, builds)
            .unwrap();
        let path = root.path().join(job.folder_digest().to_string());
        job.save(&path).await.unwrap();
        let args = transact_args(&["--local", "--job", path.to_str().unwrap()]);
        let error = run(args, &context).await.unwrap_err();
        assert!(error.to_string().contains("Apple"), "{error:#}");
        assert!(context.local_content().get().is_none());
    }
    context.close().await;
}

#[tokio::test]
async fn truncated_transcription_never_reaches_stdout() {
    use hellas_client::model::{GpuDialect, evaluator};
    use hellas_rpc::protocol::invocation::Artifact;

    let model = Path::new(env!("CARGO_MANIFEST_DIR")).join("../client/src/model/whisper/mini");
    let package = ModelPackage::open(&model, &evaluator(GpuDialect::Hip, "gfx1151"))
        .await
        .unwrap();
    let output = hellas_rpc::protocol::invocation::output::InvocationOutput {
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
    let error = package.decode(&output).err().unwrap();
    assert_eq!(
        error.to_string(),
        "transcription reached the token limit; retry a shorter recording"
    );
}

#[test]
fn execution_helpers_choose_payment_or_an_imported_offer() {
    let provider = provider();
    for helper in [
        "run --source program.hex --entry main",
        "image --model model --prompt fox",
        "transcribe --model model --audio speech.wav",
        "text --model model.gguf --prompt hello",
        "fetch https://example.test --contract http",
    ] {
        let parse = |flags: &[&str]| parse(helper, flags);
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
        "transact --job job",
        "transact --settle",
        "fetch https://example.test --contract http --pay 20",
    ] {
        let error = parse(args, &[]).err().expect("missing paid provider");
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

//! A stateless local gateway for model comparisons.
use super::*;

pub(super) struct LocalCompute {
    pub gateway: Process,
    pub http: reqwest::Client,
    pub address: String,
    pub provider: hellas_auth::PublicKey,
    _directory: tempfile::TempDir,
}
impl LocalCompute {
    pub async fn start(model: &Path) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        hellas_private::restrict_directory(root).unwrap();
        let owner = Cli::new(root, "owner", AGENT_PASSKEY);
        owner.run(&["identity", "init"]).await;
        let hellas_auth::authority::CredentialHolder::Node(holder) = owner.holder().await else {
            panic!("a device key")
        };
        let (gateway, address, token) = owner.gateway(&[string(model).into()], "local.log").await;
        let http = reqwest::Client::builder()
            .default_headers(
                [(
                    reqwest::header::AUTHORIZATION,
                    reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
                )]
                .into_iter()
                .collect(),
            )
            .build()
            .unwrap();
        Self {
            gateway,
            http,
            address,
            provider: holder.public_key(),
            _directory: directory,
        }
    }
}

/// One program under `run --local`, and through a grant on a real daemon asked
/// by the CLI and by a native node. A GPU that opens must answer 42 to each;
/// without one, nothing may claim to have run it.
#[cfg(feature = "compute")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_daemon_and_native_callers_run_one_program() {
    use super::offer_gateway::OfferHost;
    use hellas_executor::{GpuDialect, catena::Gpu};
    use hellas_sdk::{job::Job, node::Target};

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    hellas_private::restrict_directory(root).unwrap();
    let program = "(def program answer : [] -> (u64 val) = const.u64.0x000000000000002a)\n";
    let mut sources = Vec::new();
    for source in catena_lang::stdlib::core_sources().chain([program]) {
        let path = root.join(format!("{:03}.hex", sources.len()));
        std::fs::write(&path, source).unwrap();
        sources.push(path);
    }
    let run = |target: &[&str], output: &Path| {
        let mut args = vec!["run", "--entry", "answer", "--returns", "u64"];
        args.extend_from_slice(target);
        args.extend(["--output", string(output), "--source"]);
        args.extend(sources.iter().map(|path| string(path)));
        args.into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    let cli = async |owner: &Cli, args: Vec<String>| {
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        owner.output(&args).await
    };
    let opened = [GpuDialect::Hip, GpuDialect::Cuda].into_iter();
    let Some(gpu) = opened.flat_map(Gpu::open).next() else {
        let owner = Cli::new(root, "owner", AGENT_PASSKEY);
        let refused = cli(&owner, run(&["--local"], &root.join("none"))).await;
        assert!(!refused.status.success() && !root.join("none").exists());
        eprintln!("no GPU runtime opened here, so no program ran");
        return;
    };
    let evaluator = gpu.evaluator();
    let host = OfferHost::start_compute(&evaluator).await;
    let access = host.access().await;
    let mut answers = Vec::new();
    let mut folder = String::new();
    for (name, target) in [
        ("local", ["--local", "--evaluator", &evaluator].as_slice()),
        (
            "grant",
            &["--access", string(&access), "--backend", &evaluator],
        ),
    ] {
        let saved = root.join(name);
        let ran = cli(&host.client, run(target, &saved)).await;
        let stderr = String::from_utf8(ran.stderr).unwrap();
        assert!(ran.status.success(), "{stderr}");
        let answer = std::fs::read(saved.join("output-0000")).unwrap();
        assert_eq!(answer, 42u64.to_le_bytes());
        let output = std::fs::read(saved.join("output.json")).unwrap();
        answers.push(serde_json::from_slice::<Value>(&output).unwrap());
        let line = stderr.lines().find_map(|line| line.strip_prefix("job: "));
        folder = line.unwrap().to_owned();
        if name == "local" {
            // Local work leaves its folder, and neither a purchase nor a grant.
            let client = Path::new(&folder).ancestors().nth(2).unwrap();
            assert!(!client.join("operations.sqlite").exists());
            assert!(!client.join("jobs/requests").exists());
            assert!(!host.client.home.join("grants").exists());
        }
    }
    let job = Job::load(Path::new(&folder)).await.unwrap();
    let node = host.native(&root.join("native")).await;
    let target = host.target(&node, &access).await;
    let Target::Grant(grant) = &target else {
        unreachable!()
    };
    let id = node.select_grant(grant, &job, None).await.unwrap();
    let mut operation = node.submit(id, target, job).await.unwrap();
    let done = operation.result().await.unwrap();
    answers.push(serde_json::to_value(&done.output).unwrap());
    drop(operation);
    node.shutdown().await.unwrap();
    for answer in &answers {
        assert_eq!(*answer, answers[0]);
    }
    eprintln!("{evaluator} answered 42 to every caller");
    host.stop().await;
}

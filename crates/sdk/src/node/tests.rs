mod storage;
use super::OperationId;
use super::operations::{self, Catalog};
use super::*;
use crate::engine::Stored;
use crate::execution::{
    Acceptance, AttemptError, Completed, ExecutionAttempt, ExecutionObservers, ExecutionTarget,
    RequestStopped, Stop, Terminal, stop_on,
};
use crate::gateway_work::WorkRequest;
use crate::paid_client::tests::concurrency::{
    cached_paid_backend, observed_controlled_paid_backend, rotate_paid_generation_for_test,
    settle_local, signed_offer,
};
use crate::test_support as ts;
use crate::transact::PurchaseError;
use commonware_runtime::Clock as _;
use futures::StreamExt as _;
use hellas_auth::authority::*;
use hellas_authority::model::grant::records::SignedOffer;
use hellas_authority::test_support::{Allowance, chat_resource, compute::Compute, ids, use_http};
use hellas_channel::test_support::actors::{FRIEND, PROVIDER, ROOT};
use hellas_channel::test_support::backend::{Backend as MockBackend, Completion, Reply};
use hellas_channel::test_support::context as ctx;
use hellas_client::grant::GrantSession;
use hellas_client::grant::access_bundle::AccessBundle;
use hellas_gateway::{WorkExecutionBackend as _, WorkFetchRequest};
use hellas_rpc::ContentId;
use std::num::NonZeroUsize;
use std::path::Path;
use std::result::Result as StdResult;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::net::TcpListener;
use tokio::sync::Notify;

fn sk1() -> ProducerSigningKey {
    ProducerSigningKey::from_secret_bytes([1; 32]).unwrap()
}
fn never() -> Stop {
    stop_on(std::future::pending())
}
fn devnet() -> ChainProfile {
    ChainProfile::known(hellas_chain::genesis::Chain::Devnet)
}
fn prov(s: u8) -> ProviderAddress {
    ProviderAddress {
        enrollment: ContentId::from_bytes([s; 32]),
        node: iroh::SecretKey::from_bytes(&[s; 32]).public(),
    }
}
async fn embedded_node(dir: &Path) -> Node {
    let config = NodeConfig::embedded(StoreLocation::for_test(dir), &devnet(), ctx()).unwrap();
    Node::open(config).await.unwrap()
}

async fn buyer() -> (tempfile::TempDir, Node) {
    let dir = tempfile::tempdir().unwrap();
    let node = embedded_node(dir.path()).await;
    (dir, node)
}

async fn friend_node(path: &Path) -> Node {
    let home = StoreLocation::for_test(path);
    let id = crate::identity::create_for_test(&home.join("identity"), FRIEND.node_key());
    let cfg = NodeConfig::from_identity(&id, Some(&FRIEND.passkey()), &home, &devnet(), ctx());
    Node::open(cfg.unwrap()).await.unwrap()
}

async fn resolve_paid(node: &Node, spec: PaidTargetSpec) -> PaidTarget {
    let Target::Paid(target) = node
        .resolve(TargetSpec::Paid(Box::new(spec)))
        .await
        .unwrap()
    else {
        unreachable!()
    };
    target
}

async fn paid(node: &Node, provider: ProviderAddress, price: u64) -> PaidTarget {
    resolve_paid(node, paid_spec(node.chain().clone(), provider, price)).await
}

fn local_grant(host: &ts::Host, options: GrantSessionOptions) -> GrantTarget {
    let policy = options.target.offer().grant.policies[0].clone();
    let transport = GrantTransport::Local(host.world.service.clone().into());
    let Target::Grant(target) = Target::grant_from_parts(policy, options, transport) else {
        unreachable!()
    };
    target
}

fn fetch_job(price: u64, m: &str) -> Job {
    let (c, t, b) = (
        hellas_rpc::FetchContract::http().unwrap(),
        hellas_rpc::fetch::FetchTarget::Generic,
        ts::BODY.to_vec(),
    );
    let (svc, mth, a) = ("openai".into(), m.into(), Assurance::ProducerSigned);
    Job::fetch(t, price, c, svc, mth, b, a).unwrap()
}
fn fetch_request() -> WorkFetchRequest {
    WorkFetchRequest {
        service: "openai".into(),
        method: "responses".into(),
        body: ts::BODY.to_vec(),
    }
}

fn fetch_req() -> WorkRequest {
    WorkRequest::Fetch(fetch_request())
}
fn base_run<'a>(
    c: &'a commonware_runtime::tokio::Context,
    r: &'a WorkRequest,
    s: &'a ProducerSigningKey,
) -> super::invoke::Run<'a> {
    super::invoke::Run {
        context: c,
        request: r,
        saved_job: None,
        price: None,
        quote: None,
        signer: s,
        deadline: None,
        stop: never(),
        proposed: Arc::new(AtomicBool::new(false)),
        observers: Default::default(),
        deliver: None,
        attempt: None,
        on_healthy: None,
        generation: None,
    }
}
fn paid_spec(chain: ChainDir, p: ProviderAddress, max_price: u64) -> PaidTargetSpec {
    let (a, d, ac) = (
        Assurance::ProducerSigned,
        Default::default(),
        Default::default(),
    );
    PaidTargetSpec::new(chain, p, vec![], a, d, max_price, ac, None, None)
}
async fn seed_journal(
    chain: &ChainDir,
    seed: u8,
    keys: [u8; 2],
) -> (ProviderAddress, ts::PaidFixture) {
    let pnode = iroh::SecretKey::from_bytes(&[seed; 32]).public();
    let p = ts::address(pnode);
    let f =
        ts::PaidFixture::with_client_owner(chain.network(), keys, Some(ROOT.passkey().party_key()));
    let jr = chain.client_journals(&p.to_string());
    jr.durability().create_dir_all(&jr).unwrap();
    let orig = f.write_completed_client_setup(&jr, pnode).await;
    let signed = crate::paid_client::tests::concurrency::signed_offer(&f, pnode);
    crate::client_owner::seed_fixture_duty(
        chain,
        ROOT.principal(),
        ts::signer(1).party_key(),
        &signed,
    )
    .await
    .unwrap();
    let cc = crate::chain_home::open_client_content(chain).await.unwrap();
    let ch = f.descriptor.channel().clone();
    let v = hellas_kernel::Secp256k1Verifier::new();
    let mut st = hellas_channel::work_store::ChannelStore::open_fixture(
        &jr,
        ch,
        hellas_kernel::Side::A,
        orig,
        cc.clone(),
        &v,
    )
    .await
    .unwrap();
    st.close().await.unwrap();
    cc.close().await;
    (p, f)
}
fn core_opts(dir: &Path, chain: ChainDir, host: &ts::Host, seed: u8) -> crate::daemon::Options {
    crate::daemon::Options {
        discovery: false,
        endpoint: None,
        remote_control: Default::default(),
        request_timeouts: Default::default(),
        context: ctx(),
        prover: None,
        chain,
        home: StoreLocation::for_test(dir),
        signer: Arc::new(PROVIDER.node_key()),
        transport: iroh::SecretKey::from_bytes(&[seed; 32]),
        settlement: ts::signer(1),
        owner: Some(Arc::new(ROOT.passkey())),
        node: host.world.service.node().clone(),
        content: host.content.clone(),
    }
}
fn paid_entry(target: PaidTarget) -> crate::BackendEntry {
    crate::BackendEntry {
        target: Ok(Target::Paid(target)),
        evaluator: None,
        max_in_flight: NonZeroUsize::new(2).unwrap(),
    }
}

fn single_gw(target: PaidTarget) -> Arc<crate::ExecutorGateway> {
    crate::ExecutorGateway::new(
        [("paid".into(), paid_entry(target))].into(),
        Arc::new(sk1()),
        ctx(),
    )
}
async fn acq_paid(t: &PaidTarget) -> StdResult<super::paid::PaidLease, AttemptError> {
    let (c, r, s) = (ctx(), fetch_req(), sk1());
    t.acquire(&base_run(&c, &r, &s)).await
}
async fn start_paid_job(
    target: PaidTarget,
    starts: &mut tokio::sync::mpsc::UnboundedReceiver<usize>,
    expected: usize,
) -> tokio::task::JoinHandle<StdResult<Completed, AttemptError>> {
    let accepted = Arc::new(Notify::new());
    let notify = accepted.clone();
    let job = tokio::spawn(async move {
        let (c, req, s) = (ctx(), fetch_req(), sk1());
        let mut run = base_run(&c, &req, &s);
        run.observers.accepted = Some(Arc::new(move |_| notify.notify_one()));
        run.deliver = Some(Box::new(|_| Ok(())));
        target.invoke(run).await
    });
    assert_eq!(starts.recv().await.unwrap(), expected);
    accepted.notified().await;
    job
}

fn held_lock(root: &StoreLocation, name: &str) -> std::fs::File {
    root.durability().create_dir_all(root).unwrap();
    let lock = hellas_private::open_lock_beside(&root.join(name)).unwrap();
    lock.try_lock().unwrap();
    lock
}

fn external_owner(home: &StoreLocation, chain: &ChainDir) -> ClientOwner {
    let id = crate::identity::load_or_create(&home.join("identity")).unwrap();
    let pk = crate::identity::principal(home).unwrap();
    let key = crate::identity::settlement_signer(&id).unwrap();
    ClientOwner::new(Arc::new(pk), key.party_key(), chain).unwrap()
}

type Files = BTreeMap<std::path::PathBuf, (hellas_auth::Digest, std::time::SystemTime)>;

/// Every file under `home`, and when `client` last gained or lost one.
fn files(home: &Path, client: &Path) -> (Files, std::time::SystemTime) {
    let modified = |path: &Path| path.metadata().unwrap().modified().unwrap();
    let read = |file: std::path::PathBuf| {
        let hash = hellas_auth::Digest::hash(&std::fs::read(&file).unwrap());
        let modified = modified(&file);
        (file, (hash, modified))
    };
    let files = hellas_channel::test_support::all_files(home);
    (files.into_iter().map(read).collect(), modified(client))
}

/// Whether another process holds a POSIX lock anywhere on `path`.
#[cfg(unix)]
fn locked(path: &Path) -> bool {
    use std::os::fd::AsRawFd as _;
    let file = std::fs::File::open(path).unwrap();
    // SAFETY: every field of `flock` is an integer, so all zeroes is valid.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as _;
    // SAFETY: `file` is open, and `lock` is a valid `flock` to read and write.
    let asked = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) };
    assert_eq!(asked, 0);
    lock.l_type != libc::F_UNLCK as libc::c_short
}

#[cfg(not(unix))]
fn locked(_: &Path) -> bool {
    true
}

const PROBE: &str = "HELLAS_CATALOG_PROBE";

#[tokio::test]
async fn find_paid_reads_live_closed_and_crash_left_catalogs_without_writes() {
    use std::fs;
    if let Some(client) = std::env::var_os(PROBE) {
        let client = Path::new(&client);
        let locks = ["sqlite", "sqlite-shm"]
            .map(|end| locked(&client.join("operations").with_extension(end)));
        println!("\nprobe {:?} {locks:?}", files(client, client));
        return;
    }
    let (dir, node) = buyer().await;
    let (job, provider) = (fetch_job(7, "responses"), prov(8));
    let chain = node.chain();
    let (owner, network) = (node.principal().unwrap(), chain.network());
    let row = |id| operations::Row::purchase(network, owner, provider, id, &job);
    let catalog = operations::Catalog::paid(chain, true).await.unwrap();
    let catalog = catalog.unwrap();
    let id = OperationId::generate().unwrap();
    let mut first = row(id);
    first.selector = Some(job.digest().to_string());
    assert!(catalog.reserve(&first).await.unwrap());
    let client = chain.client();
    let db = client.join("operations.sqlite");
    let wal = db.with_extension("sqlite-wal");
    let shm = db.with_extension("sqlite-shm");
    let files = || files(dir.path(), &client);
    // Reading a live database here would drop this process's own locks on it.
    let copies = tempfile::tempdir().unwrap();
    let mut copy = std::process::Command::new("cp");
    assert!(
        copy.args([&wal, &shm])
            .arg(copies.path())
            .status()
            .unwrap()
            .success()
    );
    let [first_log, first_index] =
        [&wal, &shm].map(|path| fs::read(copies.path().join(path.file_name().unwrap())).unwrap());
    let next = row(OperationId::generate().unwrap());
    let next = operations::select_paid(chain, next, &job, PurchaseIntent::BuyAgain);
    let next = next.await.unwrap();
    assert_ne!(id, next);
    let check = || async {
        let before = files();
        assert_eq!(node.find_paid(&job).await.unwrap(), Some((next, provider)));
        assert_eq!(files(), before);
    };
    let probe = || {
        let name = "find_paid_reads_live_closed_and_crash_left_catalogs_without_writes";
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("node::tests::{name}"), "--nocapture"])
            .env(PROBE, client.as_path())
            .output()
            .unwrap();
        let output = String::from_utf8(output.stdout).unwrap();
        let found = output.lines().find(|line| line.starts_with("probe "));
        found.expect(&output).to_owned()
    };
    let before = probe();
    assert!(before.ends_with("[true, true]"), "{before}");
    assert_eq!(node.find_paid(&job).await.unwrap(), Some((next, provider)));
    assert!(node.operation(next).await.unwrap().is_some());
    assert_eq!(probe(), before);

    let live = [&db, &wal, &shm].map(|path| fs::read(path).unwrap());
    // A lookup may span the last writer closing and removing the index.
    let _during_close = crate::wal::Index::hold(&db).unwrap();
    check().await;
    catalog.close().await.unwrap();
    fs::remove_file(client.join("operations.sqlite.lock")).unwrap();
    assert!(!wal.exists() && !shm.exists());
    check().await;
    fs::write(&wal, []).unwrap();
    check().await;
    fs::write(&wal, &live[1][..32]).unwrap(); // Header only, no commits yet.
    check().await;
    fs::write(&wal, b"truncated").unwrap();
    let before = files();
    assert!(node.find_paid(&job).await.is_err());
    assert_eq!(files(), before);
    // Only a catalog that never had a schema may have an unsized index.
    fs::write(&wal, []).unwrap();
    fs::write(&shm, [0; 3]).unwrap();
    assert!(node.find_paid(&job).await.is_err());
    fs::remove_file(&shm).unwrap();
    fs::write(&db, &live[0]).unwrap();
    fs::write(&wal, &live[1]).unwrap();
    check().await;
    // An appended but unpublished commit must not expose `next`. Truncation
    // to the previous valid commit must not silently select `id` either.
    assert!(live[1].starts_with(&first_log) && first_log.len() < live[1].len());
    for (log, index) in [
        (live[1].as_slice(), &live[2][..3]),
        (&live[1], &first_index),
        (&first_log, &live[2]),
        (&[], &live[2][..48]),
        (&[], &live[2]),
    ] {
        fs::write(&wal, log).unwrap();
        fs::write(&shm, index).unwrap();
        let before = files();
        assert!(node.find_paid(&job).await.is_err());
        assert_eq!(files(), before);
    }
    fs::write(&wal, &live[1]).unwrap();
    check().await;

    fs::remove_file(dir.path().join("principal.key")).unwrap();
    let reopened = embedded_node(dir.path()).await;
    let before = files();
    assert!(reopened.find_paid(&job).await.is_err());
    assert_eq!(files(), before);
}

/// A refused target must leave the ID free and the catalog uncreated.
#[tokio::test]
async fn unusable_paid_targets_reserve_nothing() {
    let (_dir, node) = buyer().await;
    let elsewhere = tempfile::tempdir().unwrap();
    let foreign = ChainDir::prepare(&StoreLocation::for_test(elsewhere.path()), &devnet()).unwrap();
    let job = fetch_job(25, "responses");
    let (_other, borrower) = buyer().await;
    let resolve =
        |on, chain: &ChainDir, price| resolve_paid(on, paid_spec(chain.clone(), prov(0x42), price));
    let (_fixture, resident, ..) = observed_controlled_paid_backend().await;
    for paid in [
        resident,
        resolve(&node, node.chain(), 24).await,
        resolve(&node, &foreign, 25).await,
        resolve(&borrower, node.chain(), 25).await,
    ] {
        let id = OperationId::generate().unwrap();
        let selected = node
            .select_paid(&paid, &job, PurchaseIntent::ContinueOrStart)
            .await;
        for refused in [
            selected.map(|_| ()),
            node.submit(id, Target::Paid(paid), job.clone())
                .await
                .map(|_| ()),
        ] {
            assert!(
                matches!(refused, Err(Error::Invalid(_) | Error::Identity(_))),
                "{refused:?}"
            );
        }
        assert!(!node.chain().client().join("operations.sqlite").exists());
        assert!(!foreign.as_path().exists());
        for home in [&node, &borrower] {
            assert!(home.existing_principal().is_err(), "a refusal made a key");
        }
    }
    borrower.shutdown().await.unwrap();
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_caller_that_gave_up_or_a_stopped_node_claims_nothing() {
    let (dir, node) = buyer().await;
    let home = StoreLocation::for_test(dir.path());
    let target = Target::Paid(paid(&node, prov(0x42), 25).await);
    let id = OperationId::generate().unwrap();
    let submit = |deadline, stop| {
        let options = RunOptions {
            deadline,
            stop,
            ..Default::default()
        };
        node.submit_with(id, target.clone(), fetch_job(25, "responses"), options)
    };
    let untouched = || !node.chain().client().join("operations.sqlite").exists();
    let refused = async |deadline, stop, reason| {
        let err = submit(deadline, stop).await.err().unwrap().into_execution();
        assert!(matches!(err, ExecutionError::Stopped(actual) if actual == reason));
        assert!(untouched());
    };
    refused(
        None,
        Some(stop_on(std::future::ready(()))),
        RequestStopped::Disconnected,
    )
    .await;

    // Another process is claiming and never finishes.
    let claiming = held_lock(&home, "operations");
    let soon = node.context().current() + Duration::from_millis(50);
    refused(Some(soon), None, RequestStopped::Deadline).await;
    claiming.unlock().unwrap();

    node.shutdown().await.unwrap();
    assert!(matches!(
        submit(None, None).await,
        Err(Error::Unavailable(_))
    ));
    assert!(untouched());
}

#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "a replacement no writer here makes"
)]
async fn a_report_covers_only_the_result_handed_over_in_time() {
    use sqlx::Connection as _;
    let (_dir, node) = buyer().await;
    let target = Target::Paid(paid(&node, prov(0x42), 25).await);
    let job = fetch_job(25, "responses");
    let id = node
        .seed_retained_paid_for_test(&target, &job, None)
        .await
        .unwrap();
    let reported = async || node.operation(id).await.unwrap().unwrap().reported;

    // The sink outlasts the deadline, so its caller may not acknowledge.
    let deadline = node.context().current() + Duration::from_secs(2);
    let options = RunOptions {
        deadline: Some(deadline),
        ..Default::default()
    };
    let slow = node.submit_with(id, target, job, options).await;
    let mut slow = slow.unwrap();
    slow.result().await.unwrap();
    node.context().sleep_until(deadline).await;
    assert!(matches!(
        slow.report_delivered().await.map_err(Error::into_execution),
        Err(ExecutionError::Stopped(RequestStopped::Deadline))
    ));
    drop(slow);
    assert!(!reported().await);

    let mut operation = node.resume(id).await.unwrap();
    operation.result().await.unwrap();
    let db = node.chain().client().join("operations.sqlite");
    let db = sqlx::sqlite::SqliteConnectOptions::new().filename(db);
    let mut db = sqlx::SqliteConnection::connect_with(&db).await.unwrap();
    let mut change = async |sql| sqlx::raw_sql(sql).execute(&mut db).await.unwrap();
    for (replace, restore) in [
        (
            "UPDATE completion SET transcript = CAST(transcript || x'00' AS BLOB)",
            "UPDATE completion SET transcript = substr(transcript, 1, length(transcript) - 1)",
        ),
        (
            "CREATE TABLE held AS SELECT * FROM completion; DELETE FROM completion",
            "INSERT INTO completion SELECT * FROM held; DROP TABLE held",
        ),
    ] {
        change(replace).await;
        let refused = operation
            .report_delivered()
            .await
            .map_err(Error::into_execution);
        assert!(matches!(
            refused,
            Err(ExecutionError::Purchase(PurchaseError::Stale))
        ));
        change(restore).await;
        assert!(!reported().await);
    }
    for _ in 0..2 {
        operation.report_delivered().await.unwrap();
        assert!(reported().await);
    }
}

#[tokio::test]
async fn both_intents_require_one_exact_selector_and_matching_terms() {
    use PurchaseIntent::{BuyAgain, ContinueOrStart};
    let (_dir, node) = buyer().await;
    let (job, provider) = (fetch_job(7, "responses"), prov(8));
    let target = paid(&node, provider, job.price()).await;
    let select = |intent| node.select_paid(&target, &job, intent);
    let id = select(ContinueOrStart).await.unwrap();
    assert_eq!(node.find_paid(&job).await.unwrap(), Some((id, provider)));
    let catalog = operations::Catalog::paid(node.chain(), false).await;
    let catalog = catalog.unwrap().unwrap();
    let owner = node.principal().unwrap();
    let network = node.chain().network();
    let row = catalog
        .row(owner.as_bytes(), network.as_str(), id)
        .await
        .unwrap()
        .unwrap();
    let mut duplicate = row.clone();
    duplicate.id = OperationId::generate().unwrap().to_bytes().into();
    duplicate.selector = Some("other".into());
    assert!(!catalog.reserve(&duplicate).await.unwrap());
    let mut invalid = [row.clone(), row.clone(), row.clone(), row];
    invalid[0].selector = None;
    invalid[1].selector = duplicate.selector;
    invalid[2].price = Some(8_u64.to_be_bytes().into());
    invalid[3].input = [0; 32].into();
    for corrupt in invalid {
        catalog.replace_for_test(&corrupt).await;
        assert!(node.find_paid(&job).await.is_err());
        for intent in [ContinueOrStart, BuyAgain] {
            assert!(select(intent).await.is_err());
        }
        assert_eq!(catalog.counts().await.unwrap(), (1, 0));
    }
    node.shutdown().await.unwrap();
    assert!(matches!(
        node.find_paid(&job).await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(select(BuyAgain).await, Err(Error::Unavailable(_))));
}

#[tokio::test]
async fn resolve_does_not_open_paid_state_or_bind_listeners() {
    let (dir, node) = buyer().await;
    let (home, profile) = (StoreLocation::for_test(dir.path()), devnet());
    let chain = ChainDir::prepare(&home, &profile).unwrap();
    let pspec = |p, price| TargetSpec::Paid(Box::new(paid_spec(chain.clone(), prov(p), price)));
    let a = node.resolve(pspec(0x11, 50)).await.unwrap();
    let b = node.resolve(pspec(0x11, 50)).await.unwrap();
    assert_ne!(a.instance(), b.instance());
    assert!(!dir.path().join("chains").exists() && !dir.path().join("identity").exists());
    assert!(!node.has_open_client_resources().await && !node.has_bound_endpoints());
    assert!(matches!(
        node.resolve(pspec(0x11, 0)).await,
        Err(Error::Invalid(_))
    ));

    // M13: missing existing paid attempt leaves chain dir absent.
    let job = fetch_job(50, "responses");
    let missing = Stored::paid(&chain, prov(0x31), ROOT.principal(), &job, [7; 16]);
    assert!(missing.reopen().await.is_err());
    assert!(!chain.as_path().exists());

    // M15: ephemeral --validator override preserves durable profile.json.
    let dur = profile
        .with_validators(vec!["ws://127.0.0.1:10001".into()])
        .unwrap();
    let dchain = ChainDir::open(&home, &dur).unwrap();
    let ovs = paid_spec(dchain.clone(), prov(0x44), 50)
        .with_validators(vec!["ws://127.0.0.1:19999".into()]);
    let mut ov = node.resolve(TargetSpec::Paid(Box::new(ovs))).await.unwrap();
    let _ = ov
        .quote(Some(node.context().current() + Duration::from_millis(10)))
        .await;
    assert_eq!(
        ChainDir::discover(&home).unwrap()[0].validators(),
        dchain.validators()
    );

    // N1: named target registry uses weak refs so dropping Node frees it.
    node.register_named("down", Err("offline".into()));
    let down = node.resolve(TargetSpec::Named("down".into())).await;
    assert!(matches!(down, Err(Error::Unavailable(ref m)) if m == "offline"));
    node.register_named("paid", Ok(a));
    let weak = node.downgrade_for_test();
    node.shutdown().await.unwrap();
    drop((b, ov, node));
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn standalone_and_scoped_fetch_quotes_check_the_wallet_before_dialing() {
    let (dir, node) = buyer().await;
    let (home, profile) = (StoreLocation::for_test(dir.path()), devnet());
    let chain = ChainDir::open(&home, &profile).unwrap();
    // The books belong to ROOT, so this embedded owner's wallet lacks the setup.
    let (provider, _) = seed_journal(&chain, 0x71, [0x71, 0x72]).await;
    let validator = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", validator.local_addr().unwrap());
    let spec = paid_spec(chain, provider, ts::PRICE).with_validators(vec![url]);
    let mut target = resolve_paid(&node, spec).await;
    let mismatch = |error: &ExecutionError| {
        matches!(
            error,
            ExecutionError::Paid(PaidClientError::InputMismatch(
                "settlement client identity or wallet setup duty"
            ))
        )
    };
    tokio::select! {
        _ = validator.accept() => panic!("a quote dialed before reconciling the wallet"),
        () = async {
            assert!(matches!(
                target.quote(None).await,
                Err(Error::Execution(error)) if mismatch(&error)
            ));
            assert!(matches!(
                acq_paid(&target).await,
                Err(AttemptError::PreProposal(error)) if mismatch(&error)
            ));
        } => {}
    }
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn identical_bundle_selects_the_same_resource_in_both_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let loc = StoreLocation::for_test(dir.path());
    let profile = devnet();
    let id = crate::identity::create_for_test(&loc.join("identity"), FRIEND.node_key());
    let (pk, subject) = (FRIEND.passkey(), FRIEND.principal());
    let holder = NodeKey::from_public_key(id.node_key.public_key()).unwrap();
    let al = Compute.allowance(ids::ALLOWANCE, FRIEND);
    let r1 = al.definition.policies[0].resource;
    let r2 = ResourceId(hellas_auth::Digest::hash(b"r2"));
    let mut p2 = al.definition.policies[0].clone();
    p2.resource = r2;
    p2.name = "second".into();
    let host = ts::Host::builder().with_allowance(al).build().await;
    let base_offer = host.options(vec![]).target.offer().clone();
    let s1 = SignedOffer::sign(base_offer.clone(), &PROVIDER.node_key()).unwrap();

    let cred = host.world.secret(FRIEND);
    let save = |offers, name: &str| {
        let p = dir.path().join(name);
        let credential = CredentialSecret::from_parts(cred.id(), *cred.expose_secret());
        let b = AccessBundle {
            offers,
            authority: host.application.authority,
            authorization: host.application.authorization,
            subject,
            holder,
            credential,
            expires: UnixMillis(u64::MAX),
            label: None,
        };
        b.save(&p).unwrap();
        p
    };

    let ecfg = NodeConfig::from_identity(&id, Some(&pk), &loc, &profile, ctx()).unwrap();
    let emb = Node::open(ecfg).await.unwrap();
    let sk = crate::identity::settlement_signer(&id).unwrap();
    let ch = ChainDir::prepare(&loc, &profile).unwrap();
    let nk = Arc::new(id.node_key.clone());
    let dcfg = NodeConfig::service(
        loc.clone(),
        ch,
        nk.clone(),
        &id.transport_key,
        sk,
        Some(Arc::new(pk)),
        ctx(),
    );
    let dmn = Node::open(dcfg).await.unwrap();
    let res = async |path: &Path, resource| {
        let acc = TargetSpec::Access {
            file: path.to_path_buf(),
            provider: None,
            assurance: Default::default(),
            apple_policy: Default::default(),
            resource,
        };
        let bundle = Box::new(AccessBundle::load(path, &subject, &holder).unwrap());
        let g = TargetSpec::GrantBundle {
            bundle,
            provider: None,
            assurance: Default::default(),
            apple_policy: Default::default(),
            resource,
            evaluator: None,
            control_timeout: Duration::from_secs(90),
        };
        (emb.resolve(acc).await, dmn.resolve(g).await)
    };

    let single = save(vec![s1.clone()], "single.access");
    let (Ok(Target::Grant(eg)), Ok(Target::Grant(dg))) = res(&single, None).await else {
        panic!()
    };
    let cs =
        select_access_file(&single, subject, nk, &loc, AccessOptions::default(), ctx()).unwrap();
    assert_eq!(
        (cs.policy.resource, eg.policy(), dg.policy()),
        (r1, &cs.policy, &cs.policy)
    );
    assert_eq!((eg.provider(), dg.provider()), (cs.provider, cs.provider));

    let mut two = base_offer.clone();
    two.grant.policies.push(p2.clone());
    let ambig = save(
        vec![SignedOffer::sign(two, &PROVIDER.node_key()).unwrap()],
        "ambig.access",
    );
    let (ea, da) = res(&ambig, None).await;
    assert!(ea.is_err() && da.is_err());
    let (Ok(Target::Grant(es)), Ok(Target::Grant(ds))) = res(&ambig, Some(r2)).await else {
        panic!()
    };
    assert_eq!((es.policy().resource, ds.policy().resource), (r2, r2));

    // M19: two resources on one grant share Node's pooled grant channel across direct & gateway targets.
    assert!(Arc::ptr_eq(eg.channel(), es.channel()));
    let entry = crate::BackendEntry {
        target: Target::Grant(es)
            .activate()
            .await
            .map_err(|e| e.to_string()),
        evaluator: None,
        max_in_flight: NonZeroUsize::MIN,
    };
    let bs = [("r2".into(), entry)].into();
    let pr = emb.producer().unwrap().clone();
    let d = Default::default();
    let gc = Some(emb.grant_channels());
    let gw = crate::ExecutorGateway::prepare(bs, pr, ts::jobs(), None, &d, &[], gc);
    let gwb = gw.backend("r2").unwrap().grant().unwrap();
    assert!(Arc::ptr_eq(&gwb.channel, eg.channel()));
    gw.drain().await.unwrap();

    let mut o2 = base_offer;
    o2.grant.id = GrantId([212; 16]);
    o2.grant.policies = vec![p2];
    let multi = save(
        vec![s1, SignedOffer::sign(o2, &PROVIDER.node_key()).unwrap()],
        "multi.access",
    );
    let (em, dm) = res(&multi, Some(r2)).await;
    assert!(em.is_err() && dm.is_ok());
    emb.shutdown().await.unwrap();
    dmn.shutdown().await.unwrap();
    host.world.service.shutdown().await.unwrap();
    host.content.close().await;
}

#[tokio::test]
async fn local_rejection_and_committed_failure_have_distinct_routing_results() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (a0, r0) = (arrived.clone(), release.clone());
    let up = tokio::spawn(async move {
        let mut n = 0usize;
        while let Ok((mut s, _)) = l.accept().await {
            n += 1;
            let (pause, a, r) = (n == 1, a0.clone(), r0.clone());
            tokio::spawn(async move {
                let _ = s.read(&mut [0u8; 512]).await;
                if pause {
                    a.notify_one();
                    r.notified().await;
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nTEST",
                    )
                    .await;
            });
        }
    });
    let (dir, node) = buyer().await;
    let home = StoreLocation::for_test(dir.path());
    let cfg_s = r#"{"kind":"fetch","max_in_flight":1,"service":"http","method":"request","upstream":{"kind":"http","allowed_hosts":["127.0.0.1"],"plain_http_hosts":["127.0.0.1"],"allow_private_addresses":true}}"#;
    let cfg: crate::daemon_config::Backend = serde_json::from_str(cfg_s).unwrap();
    let target = node
        .resolve(TargetSpec::Fetch {
            configured: Box::new(cfg),
        })
        .await
        .unwrap();
    let mk = |svc: &str, cap: usize| {
        let body =
            format!(r#"{{"url":"http://{addr}/ok","method":"GET","max_response_bytes":{cap}}}"#)
                .into_bytes();
        WorkRequest::Fetch(WorkFetchRequest {
            service: svc.into(),
            method: "request".into(),
            body,
        })
    };
    let prop = Arc::new(AtomicBool::new(false));
    let acc = Arc::new(AtomicUsize::new(0));
    let call = |req, dl, st, fail: bool| {
        let (n, t, p, a) = (node.clone(), target.clone(), prop.clone(), acc.clone());
        let obs = ExecutionObservers {
            accepted: Some(Arc::new(move |_| {
                a.fetch_add(1, Ordering::SeqCst);
            })),
            ..Default::default()
        };
        let del: crate::execution::Delivery<'static> = if fail {
            Box::new(|_| Err(std::io::Error::other("del").into()))
        } else {
            Box::new(|_| Ok(()))
        };
        async move {
            n.invoke(&t, &req, None, dl, st, p, obs, Some(del), None)
                .await
        }
    };

    assert!(matches!(
        call(mk("bad", 64), None, never(), false).await,
        Err(AttemptError::PreProposal(_))
    ));
    let exp = node.context().current() - Duration::from_secs(1);
    let r_dl = call(mk("http", 64), Some(exp), never(), false).await;
    let r_dc = call(mk("http", 64), None, stop_on(std::future::ready(())), false).await;
    assert!(matches!(
        r_dl,
        Err(AttemptError::Stopped(RequestStopped::Deadline))
    ));
    assert!(matches!(
        r_dc,
        Err(AttemptError::Stopped(RequestStopped::Disconnected))
    ));
    assert!(!prop.load(Ordering::Acquire) && acc.load(Ordering::SeqCst) == 0);

    let h1 = tokio::spawn(call(mk("http", 64), None, never(), false));
    arrived.notified().await;
    let busy = call(mk("http", 64), None, never(), false).await;
    assert!(
        matches!(busy, Err(AttemptError::PreProposal(ref e)) if matches!(**e, ExecutionError::LocalAdmission(_)))
    );
    release.notify_one();
    assert!(!h1.await.unwrap().unwrap().transcript.is_empty());

    let fail = call(mk("http", 1), None, never(), true).await;
    assert!(
        matches!(fail, Err(AttemptError::Committed(ref e)) if matches!(**e, ExecutionError::Delivery(_)))
    );
    assert!(prop.load(Ordering::Acquire) && acc.load(Ordering::SeqCst) == 2);
    assert!(ChainDir::discover(&home).unwrap().is_empty() && !dir.path().join("grants").exists());
    up.abort();
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn offline_replay_neither_opens_nor_funds_a_session() {
    let dir = tempfile::tempdir().unwrap();
    let home = StoreLocation::for_test(dir.path());
    let profile = devnet();
    let chain = ChainDir::open(&home, &profile).unwrap();
    let identity = crate::identity::load_or_create(&home.join("identity")).unwrap();
    let pk = crate::identity::principal(&home).unwrap();
    let principal =
        PrincipalId::from_public_key(hellas_auth::PublicKey::P256(pk.party_key().to_bytes()))
            .unwrap();
    let p = prov(0x42);
    let price = 25u64;
    let wid = hellas_auth::Digest::hash(b"off-w");
    let job = fetch_job(price, "responses");
    let other = fetch_job(price, "other");
    let id = OperationId::from_bytes([8; 16]);
    let stored = Stored::paid(&chain, p, principal, &job, id.to_bytes());
    let cid = hellas_auth::Digest::hash(b"off-c");
    let sid = hellas_channel::model::bundle::SetupId::from_bytes([9; 32]);
    let mut att = stored.open().await.unwrap();
    att.seed_retained_paid_for_test(
        ExecutionTarget {
            network: chain.network(),
            provider: p,
        },
        cid,
        sid,
        wid,
        None,
    )
    .await
    .unwrap();

    // Replay must work while somebody else owns the wallet. Keep the same
    // attempt open to exercise the pre-proposal refusal path.
    let _external = external_owner(&home, &chain);
    let config = NodeConfig::from_identity(&identity, Some(&pk), &home, &profile, ctx()).unwrap();
    let node = Node::open(config).await.unwrap();
    let pt = Target::Paid(paid(&node, p, price).await);
    let delivered = Arc::new(AtomicUsize::new(0));
    let proposed = Arc::new(AtomicBool::new(false));
    let mut replay = async |job: &Job, deadline| {
        let req = WorkRequest::Job(job.input().clone(), job.source_hints().clone());
        let count = delivered.clone();
        let sink: crate::execution::Delivery<'static> = Box::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        node.invoke(
            &pt,
            &req,
            Some(price),
            deadline,
            never(),
            proposed.clone(),
            Default::default(),
            Some(sink),
            Some(&mut att),
        )
        .await
    };
    let wrong = replay(&other, None).await;
    let late = replay(&job, Some(std::time::UNIX_EPOCH)).await;
    assert!(
        matches!(wrong, Err(AttemptError::PreProposal(ref e)) if matches!(**e, ExecutionError::Identity))
    );
    assert!(matches!(
        late,
        Err(AttemptError::Stopped(RequestStopped::Deadline))
    ));
    assert!(delivered.load(Ordering::SeqCst) == 0 && !att.inspect().await.unwrap().reported);
    drop(att);

    let mut replay = node.submit(id, pt, job).await.unwrap();
    let done = replay.result().await.unwrap();
    assert!(done.live.is_none() && done.work_id == wid);
    replay.report_delivered().await.unwrap();
    assert!(node.operation(id).await.unwrap().unwrap().reported);
    assert!(
        !node.has_bound_endpoints()
            && !node.has_open_client_resources().await
            && !chain.client().join("content").exists()
    );
    node.shutdown().await.unwrap();
}

#[path = "../../../attestation/tests/fixtures/apple.rs"]
mod apple;

#[tokio::test]
async fn offline_compute_replay_checks_saved_assurance_and_apple_pins() {
    use hellas_attestation::DEFAULT_APP_ID;
    use hellas_channel::test_support::channel::{environment, evaluator, plan, program_content};
    use hellas_rpc::Assurance::{AppleAppAttest, ProducerSigned};

    let (dir, node) = buyer().await;
    let chain = node.chain();
    let content = program_content().await;
    let basic = Job::compute(25, evaluator(), environment(), plan(), vec![], content)
        .await
        .unwrap();
    let work = hellas_auth::Digest::hash(b"seeded work");
    let app = "2F53L9ZR3N.ai.hellas.app-attest-spike";
    let build = "320cb97347ecf28369401a21ba85553008c8d8009ae6f3bffa159a0dede1eab6"
        .parse()
        .unwrap();
    let other = [0xab; 32].into();
    for (enrollment, cases) in [
        (
            None,
            [
                (AppleAppAttest, None, None, false),
                (ProducerSigned, Some(app), None, false),
                (ProducerSigned, Some(DEFAULT_APP_ID), None, false),
                (ProducerSigned, None, Some(other), false),
                (ProducerSigned, None, None, true),
            ],
        ),
        (
            Some(apple::enrollment()),
            [
                (AppleAppAttest, Some("TEAM123456.app"), Some(build), false),
                (AppleAppAttest, Some(app), Some(other), false),
                (ProducerSigned, Some(app), Some(other), false),
                (ProducerSigned, Some(app), Some(build), true),
                (AppleAppAttest, Some(app), Some(build), true),
            ],
        ),
    ] {
        let provider = enrollment
            .as_ref()
            .map_or_else(|| prov(0x42), |e| ProviderAddress::of(e).unwrap());
        let producer_only = enrollment.is_none();
        let target = Target::Paid(paid(&node, provider, basic.price()).await);
        let purchase = node
            .seed_retained_paid_for_test(&target, &basic, enrollment)
            .await
            .unwrap();
        let mut delivered = 0;
        // Repeat a refusal after delivery too. Reporting a result must not
        // change the evidence available to a stricter folder.
        for (assurance, id, hash, allowed) in cases.into_iter().chain([cases[0]]) {
            let before = delivered;
            let apps = id.map(|v| vec![v.parse().unwrap()]);
            let builds = hash.map(|v| vec![v]);
            let job = basic
                .clone()
                .with_requirements(assurance, apps, builds)
                .unwrap();
            let folder = dir.path().join(job.folder_digest().to_string());
            job.save(&folder).await.unwrap();
            let job = Job::load(&folder).await.unwrap();
            let plain = paid_spec(chain.clone(), provider, job.price());
            let mut configured = plain.clone();
            configured.assurance = job.assurance();
            configured.apple_policy = hellas_client::ApplePolicy::from_requirements(
                job.require_apple_app_id.as_deref(),
                job.require_apple_cdhash.as_deref(),
            )
            .unwrap();
            // The CLI supplies both. SDK callers can supply either one alone.
            let mut requests = vec![
                (plain.clone(), &job, false),
                (configured.clone(), &basic, false),
                (configured, &job, false),
            ];
            let expected = before + if allowed { requests.len() } else { 0 };
            // An explicit Gate-only target conflicts with the saved fixture app.
            if id == Some(app) {
                let mut gate = plain;
                gate.apple_policy = hellas_client::ApplePolicy::from_requirements(
                    Some(&[DEFAULT_APP_ID.parse().unwrap()]),
                    None,
                )
                .unwrap();
                requests.push((gate, &job, true));
            }
            for (spec, input, conflict) in requests {
                let target = Target::Paid(resolve_paid(&node, spec).await);
                let mut operation = node.submit(purchase, target, input.clone()).await.unwrap();
                let result = operation.result().await.map_err(Error::into_execution);
                if conflict {
                    assert!(matches!(
                        result,
                        Err(ExecutionError::Job(crate::job::JobError::Invalid(reason)))
                            if reason.contains("pins conflict")
                    ));
                } else if allowed {
                    let done = result.unwrap();
                    assert!(done.live.is_none() && done.work_id == work);
                    operation.report_delivered().await.unwrap();
                    delivered += 1;
                } else if producer_only {
                    assert!(matches!(result, Err(ExecutionError::InsufficientEvidence)));
                } else {
                    assert!(matches!(
                        result,
                        Err(ExecutionError::Paid(PaidClientError::Client(_)))
                    ));
                }
            }
            let facts = node.operation(purchase).await.unwrap().unwrap();
            assert_eq!(facts.work, Some(work));
            assert_eq!(delivered, expected);
            assert!(facts.result_available && facts.reported == (expected > 0));
            assert!(!node.has_bound_endpoints() && !node.has_open_client_resources().await);
        }
    }
    node.shutdown().await.unwrap();
}

fn usage_reply() -> Reply {
    Reply::events(Reply::http(
        200,
        "application/json",
        r#"{"usage":{"prompt_tokens":1,"completion_tokens":1}}"#,
    ))
}

async fn chat_host(url: &str, backend: MockBackend) -> (ts::Host, WorkRequest) {
    let template = chat_resource(url, 6);
    let mut allowance = Allowance::chat(ids::ALLOWANCE, FRIEND);
    let body = hellas_authority::test_support::http_body(
        &template,
        br#"{"model":"fixture","messages":[],"max_tokens":6}"#,
    );
    use_http(&mut allowance.definition.policies[0], template);
    let host = ts::Host::builder()
        .with_allowance(allowance)
        .with_backend(backend)
        .build()
        .await;
    let request = WorkRequest::Fetch(WorkFetchRequest {
        service: "http".into(),
        method: "fetch".into(),
        body: serde_json::to_vec(&body).unwrap(),
    });
    (host, request)
}

fn grant_job(request: WorkRequest, options: &GrantSessionOptions) -> Job {
    let policy = &options.target.offer().grant.policies[0];
    let input = request
        .admitted(&policy.invocation_policy, Assurance::ProducerSigned, false)
        .unwrap();
    Job::from_input(0, input).unwrap()
}

#[tokio::test]
async fn lease_outlives_disconnect_until_grant_cancellation_is_confirmed() {
    let backend = MockBackend {
        stop_on_cancel: true,
        reply: usage_reply(),
        ..Default::default()
    };
    let (host, req) = chat_host("https://private.fixture", backend).await;
    let st = local_grant(&host, host.options(vec![]));
    let mut target = st.clone();
    target.scoped = false;
    let channel = target.channel.clone();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let accepted = Arc::new(Notify::new());
    let (t0, a0) = (target.clone(), accepted.clone());
    let handle = tokio::spawn(async move {
        let (c, s) = (ctx(), ProducerSigningKey::generate());
        let mut run = base_run(&c, &req, &s);
        run.stop = stop_on(async move {
            let _ = stop_rx.await;
        });
        run.observers.accepted = Some(Arc::new(move |_| a0.notify_one()));
        run.deliver = Some(Box::new(|_| Ok(())));
        Target::Grant(t0).invoke(run).await
    });
    accepted.notified().await;
    host.backend.started.notified().await;
    let held = channel.session.lock().await;
    let _ = stop_tx.send(());
    host.backend.cancelled.notified().await;
    ctx().sleep(Duration::from_millis(40)).await;
    assert!(channel.active_leases() == 1 && !handle.is_finished());
    drop(held);
    let res = handle.await.unwrap();
    assert!(matches!(
        res,
        Err(AttemptError::Stopped(RequestStopped::Disconnected))
    ));
    assert_eq!(channel.active_leases(), 0);
    let sess = channel.session.lock().await;
    assert_eq!(sess.as_ref().unwrap().store().next_nonce().unwrap(), 2);
    drop(sess);
    host.backend.finish.release();
    channel.retired.store(true, Ordering::Release);
    channel.close_if_idle().await.unwrap();

    // M20 / A3: scoped release cancellation mid-await and off-runtime drop both drain cleanly.
    let sc = Arc::new(super::grant::GrantChannel::default());
    let st = GrantTarget {
        channel: sc.clone(),
        ..st
    };
    let (c, req, s) = (ctx(), fetch_req(), ProducerSigningKey::generate());
    let lease = st.acquire(&base_run(&c, &req, &s)).await.unwrap();
    let held = sc.session.lock().await;
    let mut rel = Box::pin(lease.release());
    assert!(futures::poll!(&mut rel).is_pending());
    drop((rel, held));
    sc.drain_cleanup().await;
    assert!(sc.session.lock().await.is_none());

    let (st2, sc2) = (st.clone(), sc.clone());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (c, req, s) = (ctx(), fetch_req(), ProducerSigningKey::generate());
        drop(rt.block_on(st2.acquire(&base_run(&c, &req, &s))).unwrap());
        rt.block_on(async {
            sc2.drain_cleanup().await;
            assert!(sc2.session.lock().await.is_none());
        });
    })
    .join()
    .unwrap();

    host.world.service.shutdown().await.unwrap();
    host.content.close().await;
}

#[tokio::test]
async fn a_confirmed_cancellation_outlives_its_channel_record() {
    let backend = MockBackend {
        stop_on_cancel: true,
        ..Default::default()
    };
    let (host, request) = chat_host("https://cancel.fixture", backend).await;
    let remote = host.remote().await;
    let dir = tempfile::tempdir().unwrap();
    let node = friend_node(dir.path()).await;
    let mut options = host.options(remote.addresses());
    options.journal_root = node.grant_journals(&FRIEND.principal()).unwrap();
    let policy = options.target.offer().grant.policies[0].clone();
    let job = grant_job(request, &options);
    let transport = GrantTransport::Remote(node.grant_endpoint().await.unwrap());
    let target = Target::grant_from_parts(policy, options.clone(), transport.clone());
    let id = OperationId::generate().unwrap();
    let mut operation = node.submit(id, target.clone(), job.clone()).await.unwrap();
    host.backend.started.notified().await;
    let (cancelled, ()) = tokio::join!(operation.cancel(), async {
        host.backend.cancelled.notified().await;
        host.backend.finish.release();
    });
    assert_eq!(cancelled.unwrap(), CancelOutcome::Cancelled);
    drop(operation);
    let calls = host.backend.calls.load(Ordering::SeqCst);
    let facts = node.operation(id).await.unwrap().unwrap();
    assert_eq!(
        (facts.acceptance, facts.terminal),
        (Acceptance::Accepted, Terminal::Cancelled)
    );
    assert!(matches!(
        node.resume(id)
            .await
            .map(|_| ())
            .map_err(Error::into_execution),
        Err(ExecutionError::Terminal)
    ));
    let mut again = node.submit(id, target.clone(), job.clone()).await.unwrap();
    assert!(again.result().await.is_err());
    assert_eq!(host.backend.calls.load(Ordering::SeqCst), calls);
    drop(again);

    // Crash after recording a cancellation, before the channel retires its work.
    let Target::Grant(grant) = &target else {
        unreachable!()
    };
    let id = node.select_grant(grant, &job, None).await.unwrap();
    let row = node.grant_row(grant, &job, id).unwrap();
    let mut attempt = ExecutionAttempt::grant(&options.journal_root, &row, false)
        .await
        .unwrap();
    let (c, s) = (ctx(), sk1());
    let request = WorkRequest::Job(job.input().clone(), Default::default());
    let mut run = base_run(&c, &request, &s);
    run.attempt = Some(tokio::sync::Mutex::new(&mut attempt));
    let accepted = Arc::new(Notify::new());
    let seen = accepted.clone();
    run.observers.accepted = Some(Arc::new(move |_| seen.notify_one()));
    tokio::select! {
        done = target.invoke(run) => panic!("held work ended: {:?}", done.err()),
        () = accepted.notified() => {}
    }
    drop(attempt);
    grant.channel().drain_cleanup().await;
    let catalog = Catalog::grants(&options.journal_root, false)
        .await
        .unwrap()
        .unwrap();
    let held = catalog.row(&row.owner, &row.network, id).await.unwrap();
    catalog
        .replace_for_test(&operations::Row {
            disposition: Some(1),
            ..held.unwrap()
        })
        .await;
    drop(catalog);
    node.remember(&target);
    let retained = async || {
        let mut session = GrantSession::open(options.clone(), transport.clone())
            .await
            .unwrap();
        let jobs = session.store().book().jobs().len();
        session.shutdown().await.unwrap();
        jobs
    };
    assert_eq!(retained().await, 1);
    assert_eq!(
        node.recover(id).await.unwrap().terminal,
        Terminal::Cancelled
    );
    assert_eq!(retained().await, 0);
    host.backend.finish.release();
    node.shutdown().await.unwrap();
    remote.shutdown().await;
    host.world.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn stale_paid_completion_cannot_retire_the_new_generation() {
    let (fixture, target, ep, _v) = cached_paid_backend().await;
    let gw = single_gw(target.clone());
    let backend = gw.backend("paid").unwrap();
    let paid = backend.paid().unwrap();
    let stale = acq_paid(&target).await.unwrap();
    let gen0 = stale.generation();
    let setup_a = stale.setup_id();
    let slot_a = paid.published_slot().await.unwrap();

    let setup_b = rotate_paid_generation_for_test(&fixture, paid, &ep).await;
    let gen1 = paid.channels.generation();
    assert!(gen1 == 1 && setup_a != setup_b && !stale.is_current_generation());
    backend.note_failure(&ExecutionError::RecoveryRequired, false, gen0);
    assert!(paid.reopen.lock().unwrap().is_none() && !gw.backends()[0].down);
    stale.release().await;
    assert_eq!(slot_a.users.load(Ordering::Acquire), 0);
    assert_eq!(paid.published_slot().await.unwrap().setup_id, setup_b);

    let fresh = acq_paid(&target).await.unwrap();
    assert_eq!((fresh.generation(), fresh.setup_id()), (gen1, setup_b));
    fresh.release().await;
    backend.note_failure(&ExecutionError::RecoveryRequired, false, gen1);
    backend.health(None, gen0);
    assert!(gw.backends()[0].down && *paid.reopen.lock().unwrap() == Some(gen1));
    gw.drain().await.unwrap();
    ep.close().await;
}

#[tokio::test]
async fn paid_collection_releases_exchange_lock_but_holds_job_lease() {
    let (_f, target, ch, ep, srv, serving, mut starts, gates, provider) =
        observed_controlled_paid_backend().await;
    let paid = target.resident().unwrap().clone();
    let j1 = start_paid_job(target.clone(), &mut starts, 0).await;
    let slot = paid.published_slot().await.unwrap();
    assert!(ch.exchanges.try_lock().is_ok() && paid.slot.try_lock().is_ok());
    assert!(slot.session.try_lock().is_ok() && ch.jobs.try_write().is_err());

    let j2 = start_paid_job(target, &mut starts, 1).await;
    gates[1].add_permits(1);
    let r2 = j2.await.unwrap().unwrap();
    let st = async |expected| {
        let found = provider
            .with_state(|s| {
                (
                    s.ledger(hellas_kernel::Side::A).credited_cumulative(),
                    s.jobs().count(),
                )
            })
            .await
            .unwrap();
        assert_eq!(found, expected);
    };
    st((ts::PRICE, 1)).await;
    assert!(ch.jobs.try_write().is_err() && slot.users.load(Ordering::Acquire) == 1);
    gates[0].add_permits(1);
    assert_ne!(j1.await.unwrap().unwrap().work_id, r2.work_id);
    st((2 * ts::PRICE, 0)).await;
    assert!(slot.users.load(Ordering::Acquire) == 0 && ch.jobs.try_write().is_ok());

    if let Some(p) = paid.slot.lock().await.take()
        && let Some(mut s) = p.session.lock().await.take()
    {
        s.shutdown().await;
    }
    ep.close().await;
    srv.close().await;
    assert!(serving.await.unwrap());
}

#[tokio::test]
async fn reload_between_render_and_submit_never_changes_target_or_price() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use hellas_gateway::{BackendInfo, Route, WorkEvent, WorkGatewayError as Wge, router};
    use tower::ServiceExt as _;
    let (_f1, b1, _, ep1, s1, srv1, _st1, g1, p1) = observed_controlled_paid_backend().await;
    let (_f2, mut b2, _, ep2, s2, srv2, _st2, g2, p2) = observed_controlled_paid_backend().await;
    let PaidTargetState::Resident(paid2) = &mut b2.state else {
        unreachable!()
    };
    paid2.options.expected_price = ts::PRICE * 5;
    g1[0].add_permits(4);
    g2[0].add_permits(4);
    let (signer, jobs) = (Arc::new(sk1()), ts::jobs());
    let (d, to, m) = (Default::default(), Default::default(), Default::default());
    let mk_i = |instance| {
        vec![BackendInfo {
            id: "paid".into(),
            instance,
            evaluator: None,
            max_in_flight: 2,
            in_flight: 0,
            down: false,
            error: None,
        }]
    };
    let (i1, i2) = (mk_i(101), mk_i(202));
    let rjson = r#"{"backends":["paid"],"kind":"http","targets":{"paid":{"service":"openai","method":"responses","route":{"path":"/v1/responses","method":"POST","url":"https://api.openai.com/v1/responses","max_response_bytes":4096}}}}"#;
    let route: Route = serde_json::from_str(rjson).unwrap();
    let (unbound, errs) = router::with_models(vec![route.clone()], &i1, jobs.clone(), d, &m)
        .await
        .unwrap();
    let rb = Request::post("/v1/responses").header("content-type", "application/json");
    let st = unbound
        .oneshot(rb.body(Body::from(ts::BODY.to_vec())).unwrap())
        .await
        .unwrap()
        .status();
    assert!(errs.is_empty() && st == StatusCode::SERVICE_UNAVAILABLE);

    let prepare = |target, old: Option<&crate::ExecutorGateway>, instances: &[BackendInfo]| {
        let entries = [("paid".into(), paid_entry(target))].into();
        crate::ExecutorGateway::prepare(
            entries,
            signer.clone(),
            jobs.clone(),
            old,
            &to,
            instances,
            None,
        )
    };
    let w1 = prepare(b1, None, &i1);
    let w2 = prepare(b2, Some(&w1), &i2);
    let j1 = ts::request_job(&jobs);
    assert!(w1.max_steps("paid", &j1).await.unwrap().is_some());
    let evs: Vec<_> = w1
        .fetch("paid", j1, fetch_request())
        .unwrap()
        .collect()
        .await;
    assert!(evs.iter().any(|i| matches!(i, Ok(WorkEvent::Accepted(_)))));
    p1.with_state(|s| assert_eq!(s.proposal_nonce_high_water(hellas_kernel::Side::A), 1))
        .await
        .unwrap();

    let j2 = ts::request_job(&jobs);
    assert!(w1.max_steps("paid", &j2).await.unwrap().is_some());
    let bad = w2
        .fetch("paid", j2, fetch_request())
        .unwrap()
        .next()
        .await
        .unwrap();
    assert!(matches!(bad, Err(Wge::PreProposal(ref i)) if matches!(**i, Wge::Rejected(_))));
    p2.with_state(|s| assert_eq!(s.proposal_nonce_high_water(hellas_kernel::Side::A), 0))
        .await
        .unwrap();
    w1.retire(&w2).await.unwrap();
    let ret = w1.fetch("paid", ts::request_job(&jobs), fetch_request());
    assert!(matches!(ret, Err(Wge::PreProposal(ref i)) if matches!(**i, Wge::Busy(_))));
    let r = router::router(vec![route], w2.clone(), jobs, Default::default())
        .await
        .unwrap();
    let mreq = Request::get("/v1/models").body(Body::empty()).unwrap();
    assert_eq!(r.oneshot(mreq).await.unwrap().status(), StatusCode::OK);

    w2.drain().await.unwrap();
    w1.drain().await.unwrap();
    ep1.close().await;
    s1.close().await;
    assert!(srv1.await.unwrap());
    ep2.close().await;
    s2.close().await;
    assert!(!srv2.await.unwrap());
}

#[tokio::test]
async fn m14_m16_a2_shutdown_deadlines_and_owner_release() {
    use crate::execution::{ExecutionError::Stopped, RequestStopped::Deadline};
    let (dir, node) = buyer().await;
    let (home, profile) = (StoreLocation::for_test(dir.path()), devnet());
    let chain = ChainDir::prepare(&home, &profile).unwrap();
    let mut target = Target::Paid(paid(&node, prov(0x55), 50).await);
    let mut expect_deadline = async |at| {
        let error = target.quote(Some(at)).await.err().unwrap().into_execution();
        assert!(matches!(error, Stopped(Deadline)));
    };
    expect_deadline(node.context().current() - Duration::from_secs(1)).await;
    assert!(!chain.as_path().exists() && !node.has_open_client_resources().await);

    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let (r0, d0) = (release.clone(), done.clone());
    node.set_client_open_hook(Some(Arc::new(move || {
        let (r, d) = (r0.clone(), d0.clone());
        Box::pin(async move {
            r.acquire().await.unwrap().forget();
            d.store(true, Ordering::Release);
        })
    })));
    expect_deadline(node.context().current() + Duration::from_millis(60)).await;
    {
        let mut s1 = Box::pin(node.shutdown());
        assert!(futures::poll!(&mut s1).is_pending() && !done.load(Ordering::Acquire));
    }
    let mut s2 = Box::pin(node.shutdown());
    let mut s3 = Box::pin(node.shutdown());
    assert!(futures::poll!(&mut s2).is_pending() && futures::poll!(&mut s3).is_pending());
    node.register_named("late", Err("no".into()));
    assert!(matches!(
        node.client_resources(&chain).await,
        Err(Error::Unavailable(_))
    ));
    release.add_permits(1);
    s2.await.unwrap();
    s3.await.unwrap();
    assert!(done.load(Ordering::Acquire) && !node.has_open_client_resources().await);
    let cc = crate::chain_home::open_client_content(&chain)
        .await
        .unwrap();
    cc.close().await;
    drop(external_owner(&home, &chain));

    // M14/A1: drained Core releases paid backend ClientOwner while drained Core remains alive.
    let host = ts::Host::builder().build().await;
    let cdir = tempfile::tempdir().unwrap();
    let cchain = ts::chain_dir(cdir.path(), hellas_channel::test_support::network());
    let djson = format!(
        r#"{{"backends":{{"paid":{{"kind":"paid","max_in_flight":1,"provider":"{}","max_price":50}}}}}}"#,
        prov(0x22)
    );
    let doc = serde_json::from_str(&djson).unwrap();
    let core = crate::daemon::Core::open(core_opts(cdir.path(), cchain.clone(), &host, 12), doc)
        .await
        .unwrap();
    let lock = || ClientOwner::new(Arc::new(ROOT.passkey()), ts::signer(1).party_key(), &cchain);
    assert!(matches!(
        lock(),
        Err(crate::client_owner::ClientOwnerError::Locked(_))
    ));
    core.shutdown().await.unwrap();
    drop(lock().unwrap());
    drop(core);
    host.world.service.shutdown().await.unwrap();
    host.content.close().await;
}

#[tokio::test]
async fn a1_and_n3_explicit_settlement_shutdown_and_scoped_serialization() {
    use crate::execution::{RequestStopped::Deadline, within};
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", silent.local_addr().unwrap());
    let accepts = Arc::new(AtomicUsize::new(0));
    let dialed = Arc::new(Notify::new());
    let (a0, d0) = (accepts.clone(), dialed.clone());
    let srv = tokio::spawn(async move {
        let mut k = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            a0.fetch_add(1, Ordering::AcqRel);
            d0.notify_waiters();
            k.push(s);
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let home = StoreLocation::for_test(dir.path());
    let chain = ChainDir::open(&home, &devnet().with_validators(vec![url]).unwrap()).unwrap();
    let (p, f) = seed_journal(&chain, 0x74, [0x74, 0x75]).await;
    let job = fetch_job(ts::PRICE, "responses");
    let (cid, sid, wid) = (
        f.descriptor.channel().id(),
        f.proposal.setup_id(),
        hellas_auth::Digest::hash(b"sw"),
    );
    let id = OperationId::from_bytes([8; 16]);
    let stored = Stored::paid(&chain, p, ROOT.principal(), &job, id.to_bytes());
    let mut purchase = stored.open().await.unwrap();
    let target = ExecutionTarget {
        network: chain.network(),
        provider: p,
    };
    purchase
        .seed_retained_paid_for_test(target, cid, sid, wid, None)
        .await
        .unwrap();
    drop(purchase);
    let c = ctx();
    let tk = iroh::SecretKey::from_bytes(&[0x76; 32]);
    let pk = Arc::new(PROVIDER.node_key());
    let own = Some(Arc::new(ROOT.passkey()) as Arc<dyn Authenticator>);
    let cfg = NodeConfig::service(home, chain.clone(), pk, &tk, ts::signer(1), own, ctx());
    let node = Node::open(cfg).await.unwrap();
    let p_a = paid(&node, p, ts::PRICE).await;
    let p_b = p_a.clone();
    let (PaidTargetState::Lazy(la), PaidTargetState::Lazy(lb)) = (&p_a.state, &p_b.state) else {
        unreachable!()
    };
    assert!(Arc::ptr_eq(&la.scoped_gate, &lb.scoped_gate));

    let channel = node.channel(id).await.unwrap();
    assert_eq!((channel.channel_id(), channel.setup_id()), (cid, sid));
    let settle = |dl: Option<SystemTime>| {
        let (node, channel) = (node.clone(), channel.clone());
        tokio::spawn(async move { within(&ctx(), dl, node.settle(channel)).await })
    };
    let d1 = Some(c.current() + Duration::from_millis(250));
    let t1 = settle(d1);
    tokio::select! { () = dialed.notified() => {} () = c.sleep(Duration::from_secs(3)) => panic!("dial 2") }
    assert!(lb.scoped_gate.try_lock().is_err());
    let d2 = Some(c.current() + Duration::from_millis(700));
    let t2 = settle(d2);
    c.sleep(Duration::from_millis(40)).await;
    assert!(!t2.is_finished());
    assert!(matches!(t1.await.unwrap(), Err(Deadline)));
    assert!(matches!(t2.await.unwrap(), Err(Deadline)) && accepts.load(Ordering::Acquire) >= 2);

    let before = accepts.load(Ordering::Acquire);
    let t3 = settle(None);
    while accepts.load(Ordering::Acquire) == before {
        c.sleep(Duration::from_millis(10)).await;
    }
    tokio::select! { r = node.shutdown() => r.unwrap(), () = c.sleep(Duration::from_secs(2)) => panic!("shutdown hung") }
    assert!(t3.await.unwrap().unwrap().is_err());
    drop(ClientOwner::new(Arc::new(ROOT.passkey()), ts::signer(1).party_key(), &chain).unwrap());
    srv.abort();
}

#[tokio::test]
async fn a4_and_a5_paid_generation_admission_and_recovery() {
    use crate::paid_client::{ChannelState, PaidChannelAdmission, PayerChannels};
    use hellas_chain::{client::RemoteLightClient, proof_verify::ProofVerifier};
    let (fa, target, _, ep, srv, serving, mut starts, gates, _) =
        observed_controlled_paid_backend().await;
    let gw = single_gw(target);
    let paid = gw.backend("paid").unwrap().paid().unwrap();
    let payer = PayerChannels::default();
    let c = ctx();
    let gate_ws = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();
    let gaddr = gate_ws.local_addr().unwrap();
    let gsrv = tokio::spawn(async move {
        let ws = tokio_tungstenite::accept_async(gate_ws.accept().await.unwrap().0)
            .await
            .unwrap();
        let _ = close_rx.await;
        drop(ws);
    });
    let mut cfg = paid.options.config.clone();
    cfg.chain = cfg
        .chain
        .with_validators(vec![format!("ws://{gaddr}")])
        .unwrap();
    let ver = Arc::new(ProofVerifier::for_profile(&cfg.chain).unwrap());
    let ra = RemoteLightClient::connect(format!("ws://{gaddr}"), ver)
        .await
        .unwrap();
    let ch = payer.provider(&cfg, srv.id());
    let mut opts_a = paid.options.clone();
    opts_a.config = cfg.clone();
    let pol = paid.policy.clone();
    let sk = paid.settlement_key.clone();
    let ow = paid.require_owner().unwrap();
    let funding = Default::default();
    let resident =
        super::paid::ResidentPaid::new(Some(ch.clone()), pol, opts_a, ep.clone(), sk, ow, funding);
    let target = PaidTarget {
        instance: 1,
        state: PaidTargetState::Resident(Box::new(resident)),
    };
    let gw_a = single_gw(target.clone());
    let paid_a = gw_a.backend("paid").unwrap().paid().unwrap();
    let slot = paid.slot.lock().await.take().unwrap();
    let mut sess = slot.session.lock().await.take().unwrap();
    drop(slot);
    let old_c = sess.client_for_test();
    let observe = |fixture: &ts::PaidFixture, client, remote| {
        let state = ChannelState::Funded(client, PaidChannelAdmission::Open, true);
        let offer = signed_offer(fixture, srv.id());
        ch.start(
            &c,
            state,
            fixture.descriptor.clone(),
            offer,
            &cfg,
            &ts::signer(1),
            remote,
        )
    };
    let obs_a = observe(&fa, old_c.clone(), Some(ra));
    sess.set_observer_for_test(Some(obs_a.clone()));
    paid_a.install_session_for_test(sess, 0).await;

    let slot_a = paid_a.published_slot().await.unwrap();
    let job_a = start_paid_job(target.clone(), &mut starts, 0).await;

    let ack_hold = slot_a.session.lock().await;
    let open_hold = ch.opening.lock().await;
    let t_b = target.clone();
    let job_b = tokio::spawn(async move { acq_paid(&t_b).await });
    c.sleep(Duration::from_millis(30)).await;
    assert!(paid_a.slot.try_lock().is_ok() && !job_b.is_finished());

    settle_local(&fa, &old_c).await;
    let _ = close_tx.send(());
    let bad_c = cfg
        .chain
        .clone()
        .with_validators(vec!["ws://127.0.0.1:1".into()])
        .unwrap();
    payer.update_chain(&bad_c);
    tokio::select! { _ = obs_a.stopped() => {} () = c.sleep(Duration::from_secs(3)) => panic!("obs_a") }
    let pk = hellas_kernel::SoftPasskey::from_secret_scalar([0x11; 32]).unwrap();
    let fb =
        ts::PaidFixture::with_client_owner(fa.config.network(), [31, 32], Some(pk.party_key()));
    let setup_b = fb.proposal.setup_id();
    let owner = paid_a.require_owner().unwrap();
    for fixture in [&fa, &fb] {
        crate::client_owner::seed_fixture_duty(
            &cfg.chain,
            owner.principal(),
            owner.delegate(),
            &signed_offer(fixture, srv.id()),
        )
        .await
        .unwrap();
    }
    let obs_b = observe(&fb, fb.client().await, None);
    drop(open_hold);

    let lc = acq_paid(&target).await.unwrap();
    let lb = tokio::select! { r = job_b => r.unwrap().unwrap(), () = c.sleep(Duration::from_secs(2)) => panic!("B") };
    assert_eq!((lc.generation(), lc.setup_id()), (1, setup_b));
    assert_eq!((lb.generation(), lb.setup_id()), (1, setup_b));
    drop(ack_hold);
    gates[0].add_permits(1);
    let _ = job_a.await.unwrap();
    lb.release().await;
    lc.release().await;

    // A5: shared observer holding `jobs.write()` must not block `paid_a.slot` or quotes.
    let shared_w = obs_b.jobs.write().await;
    let waiter = tokio::spawn(async move { acq_paid(&target).await });
    c.sleep(Duration::from_millis(30)).await;
    assert!(!waiter.is_finished() && paid_a.slot.try_lock().is_ok());
    let j = ts::request_job(&gw_a.jobs);
    assert!(gw_a.max_steps("paid", &j).await.is_ok());
    drop(shared_w);
    waiter.await.unwrap().unwrap().release().await;

    gsrv.abort();
    payer.shutdown().await;
    gw_a.drain().await.unwrap();
    gw.drain().await.unwrap();
    srv.close().await;
    let _ = serving.await;
    ep.close().await;
}

#[tokio::test]
async fn a8_daemon_validator_publication_updates_profile_and_wakes_observers() {
    use commonware_cryptography::{Hasher as _, Sha256};
    use hellas_chain::genesis::CustomChainFile;
    let dir = tempfile::tempdir().unwrap();
    let (profile, loc) = (devnet(), StoreLocation::for_test(dir.path()));
    let host = ts::Host::builder().build().await;
    let old_v = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new_v = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_url = format!("ws://{}", old_v.local_addr().unwrap());
    let new_url = format!("ws://{}", new_v.local_addr().unwrap());
    let mut genesis = profile.genesis().clone();
    let mut trust = profile.trust().clone();
    genesis.network_id = "secondary-a8".into();
    let gjson = serde_json::to_string(&genesis).unwrap();
    trust.network_id = genesis.network_id.clone();
    trust.genesis_sha256 = hex::encode(Sha256::hash(&[gjson.as_bytes()]));
    let old_file = CustomChainFile {
        trust,
        validators: vec![old_url],
        genesis_json: gjson,
    };
    let mut new_file = old_file.clone();
    new_file.validators = vec![new_url.clone()];
    let sec = ChainDir::open(&loc, &ChainProfile::custom(old_file).unwrap()).unwrap();
    let (paddr, _) = seed_journal(&sec, 0x77, [11, 12]).await;

    let primary = ts::chain_dir(dir.path(), hellas_channel::test_support::network());
    let c = ctx();
    let o1 = core_opts(dir.path(), primary.clone(), &host, 15);
    let core = crate::daemon::Core::restore(o1, None).await.unwrap();
    tokio::select! { r = old_v.accept() => { r.unwrap(); } () = c.sleep(Duration::from_secs(2)) => panic!("old_v") }
    let cf = serde_json::to_string(&new_file).unwrap();
    let djson = format!(
        r#"{{"listeners":{{"http":{{"kind":"http","bind":"127.0.0.1:0","require_auth":false}}}},"backends":{{"paid-sec":{{"kind":"paid","max_in_flight":1,"provider":"{paddr}","max_price":50,"chain":{cf}}}}}}}"#
    );
    let (binding, now, snap) = (
        hellas_auth::Digest::hash(b"a8"),
        hellas_channel::test_support::now(),
        host.world.snapshot().await,
    );
    let (auth, secret) = (snap.authority(), host.world.secret(ROOT));
    let pending = auth.begin_authentication(binding, now).unwrap();
    let ch = pending.challenge();
    let d = ch
        .proof_digest(auth.authority(), binding, secret.id())
        .unwrap();
    let proof = SessionProof::Passkey(hellas_auth::test_support::assertion(&ROOT.passkey(), d));
    let sess = Arc::new(
        pending
            .complete(auth, binding, secret, &proof, now)
            .unwrap(),
    );
    let rev = core.watch().0.revision;
    let doc = serde_json::from_str(&djson).unwrap();
    let r = core
        .configure(sess, binding, ids::ROOT_GRANT, rev, doc)
        .await;
    r.unwrap();
    tokio::select! { r = new_v.accept() => { r.unwrap(); } () = c.sleep(Duration::from_secs(2)) => panic!("new_v live") }
    let all = ChainDir::discover(&loc).unwrap();
    let disc = all
        .into_iter()
        .find(|d| d.state_key() == sec.state_key())
        .unwrap();
    assert_eq!(disc.validators(), [format!("{new_url}/")]);
    core.shutdown().await.unwrap();
    let o2 = core_opts(dir.path(), primary, &host, 15);
    let restarted = crate::daemon::Core::restore(o2, None).await.unwrap();
    tokio::select! { r = new_v.accept() => { r.unwrap(); } () = c.sleep(Duration::from_secs(2)) => panic!("new_v restart") }
    restarted.shutdown().await.unwrap();
    host.world.service.shutdown().await.unwrap();
    host.content.close().await;
}

#[cfg(feature = "compute")]
#[tokio::test]
async fn l10_local_compute_executor_cache_rejects_conflicting_bounds() {
    use crate::daemon_config::Execution as Exec;
    use std::num::NonZeroU64;
    let q = hellas_rpc::DEFAULT_EXECUTION_QUEUE_CAPACITY;
    let p = hellas_executor::DEFAULT_GPU_SESSION_PROGRAMS;
    let b = hellas_executor::DEFAULT_GPU_SESSION_ASSET_BYTES;
    let exp = Exec {
        queue_capacity: Some(q),
        session_programs: NonZeroUsize::new(p),
        session_asset_bytes: NonZeroU64::new(b),
    };
    let (dir, node) = buyer().await;
    let content = hellas_authority::test_support::content_store(dir.path()).await;
    let hip = hellas_client::model::evaluator(hellas_client::model::GpuDialect::Hip, "gfx1151");
    let spec = |e| TargetSpec::LocalCompute {
        content: content.clone(),
        evaluator: Some(hip.clone()),
        execution: Box::new(e),
        timeout: Duration::from_secs(60),
    };
    // Saved Apple requirements are refused first, even when no GPU opens.
    let mut job = fetch_job(20, "GET");
    job.require_apple_cdhash = Some(vec![[0xab; 32].into()]);
    let missing = || {
        let mut spec = spec(Exec::default());
        if let TargetSpec::LocalCompute { evaluator, .. } = &mut spec {
            *evaluator = Some("missing".into());
        }
        spec
    };
    for (result, reason) in [
        (node.resolve_for(missing(), &job).await, "Apple"),
        (node.resolve(missing()).await, "unregistered evaluator"),
    ] {
        let error = result.err().unwrap().to_string();
        assert!(error.contains(reason), "{error}");
    }
    node.resolve(spec(Exec::default())).await.unwrap();
    assert!(node.resolve(spec(exp)).await.is_ok());
    let mut bad = Exec {
        queue_capacity: Some(q + 1),
        ..Default::default()
    };
    assert!(node.resolve(spec(bad.clone())).await.is_err());
    bad = Exec {
        session_programs: NonZeroUsize::new(p + 1),
        ..Default::default()
    };
    assert!(node.resolve(spec(bad)).await.is_err());
    let bad3 = Exec {
        session_asset_bytes: NonZeroU64::new(b + 1),
        ..Default::default()
    };
    assert!(node.resolve(spec(bad3)).await.is_err());
    node.shutdown().await.unwrap();
    content.close().await;
}

#[tokio::test]
async fn activation_keeps_funding_controls_and_a_funded_lease_never_falls_back() {
    let (_dir, node) = buyer().await;
    let funding = SessionFundingOptions {
        on_quote: Some(Arc::new(|_| ())),
        ..Default::default()
    };
    let spec = paid_spec(node.chain().clone(), prov(0x42), 25).with_funding(funding);
    let target = node.resolve(TargetSpec::Paid(Box::new(spec))).await;
    let Target::Paid(target) = target.unwrap().activate().await.unwrap() else {
        unreachable!()
    };
    assert!(target.resident().is_some() && target.funding().on_quote.is_some());
    drop(target);
    node.shutdown().await.unwrap();

    // The session fails before proposal, just after its channel was acquired.
    for funded in [false, true] {
        let (_fixture, target, endpoint, _validator) = cached_paid_backend().await;
        let (c, request, s) = (ctx(), fetch_req(), sk1());
        let mut lease = acq_paid(&target).await.unwrap();
        lease.committed = funded;
        let published = target.resident().unwrap().published_slot().await.unwrap();
        published.session.lock().await.take();
        let failed = target.run_leased(lease, base_run(&c, &request, &s)).await;
        assert_eq!(matches!(failed, Err(AttemptError::Committed(_))), funded);
        assert_eq!(matches!(failed, Err(AttemptError::PreProposal(_))), !funded);
        endpoint.close().await;
    }
}

#[tokio::test]
async fn a_bound_purchase_never_falls_back_before_proposal() {
    let (_dir, node) = buyer().await;
    let (chain, provider) = (node.chain(), prov(0x42));
    let job = fetch_job(25, "responses");
    let mut pinned = job.clone();
    pinned.require_apple_cdhash = Some(vec![[0xab; 32].into()]);
    let mut spec = paid_spec(chain.clone(), provider, 25);
    spec.apple_policy =
        hellas_client::ApplePolicy::from_requirements(None, Some(&[[0xcd; 32].into()])).unwrap();
    let conflicting = Target::Paid(resolve_paid(&node, spec).await);
    let target = Target::Paid(paid(&node, provider, 25).await);
    let owner = node.principal().unwrap();
    let stored = Stored::paid(chain, provider, owner, &job, [1; 16]);
    let mut attempt = stored.open().await.unwrap();
    let (c, s) = (ctx(), sk1());
    let request = WorkRequest::Job(job.input().clone(), Default::default());
    let refused = async |target: &Target, saved, attempt: &mut ExecutionAttempt| {
        let mut run = base_run(&c, &request, &s);
        (run.saved_job, run.price) = (Some(saved), Some(25));
        run.attempt = Some(tokio::sync::Mutex::new(attempt));
        target.invoke(run).await.err().unwrap()
    };
    assert!(matches!(
        refused(&conflicting, &pinned, &mut attempt).await,
        AttemptError::PreProposal(_)
    ));
    attempt
        .bind_paid_target_for_funding(
            crate::transact::PurchaseTarget {
                network: chain.network().as_str().into(),
                provider,
            },
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        refused(&conflicting, &pinned, &mut attempt).await,
        AttemptError::Committed(_)
    ));
    let error = refused(&target, &job, &mut attempt).await;
    assert!(
        matches!(&error, AttemptError::Committed(error)
            if matches!(**error, ExecutionError::Paid(PaidClientError::NoRetainedChannel))),
        "{error:?}"
    );
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn grant_targets_enforce_a_saved_jobs_trust_on_fresh_warm_and_retained_work() {
    let backend = MockBackend {
        finish: Completion::Immediate,
        reply: usage_reply(),
        ..Default::default()
    };
    let (host, request) = chat_host("https://trust.fixture", backend).await;
    let options = host.options(vec![]);
    let job = grant_job(request, &options);
    let resource = options.target.offer().grant.policies[0].resource;
    let mut attested = job.input().clone();
    if let crate::job::JobInput::Fetch { assurance, .. } = &mut attested {
        *assurance = Assurance::AppleAppAttest;
    }
    let strict = Job::from_input(0, attested).unwrap();
    // Pins alone do not apply to a software root.
    let mut pinned = job.clone();
    pinned.require_apple_cdhash = Some(vec![[0xab; 32].into()]);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("attempt");
    let stored = Stored::selected(&options, resource, &job, &file);
    let mut attempt = stored.await.unwrap().open().await.unwrap();
    let mut target = local_grant(&host, options);
    // Keep the session, so the second round would reuse it.
    target.scoped = false;
    let request = WorkRequest::Job(job.input().clone(), Default::default());
    let (c, s) = (ctx(), sk1());
    let calls = || host.backend.calls.load(Ordering::SeqCst);
    for round in 0..2 {
        for tracked in [false, true] {
            let mut run = base_run(&c, &request, &s);
            run.saved_job = Some(&strict);
            run.attempt = tracked.then(|| tokio::sync::Mutex::new(&mut attempt));
            let refused = target.invoke(run).await.err().unwrap();
            assert!(
                matches!(&refused, AttemptError::PreProposal(error) | AttemptError::Committed(error)
                    if matches!(**error, ExecutionError::Grant(GrantClientError::Client(_)))),
                "{refused:?}"
            );
            // Accepted work must not fall back to another provider.
            let accepted = tracked && round == 1;
            assert_eq!(matches!(refused, AttemptError::Committed(_)), accepted);
            assert_eq!(calls(), round);
            assert_eq!(target.channel().session.lock().await.is_some(), round == 1);
        }
        let mut run = base_run(&c, &request, &s);
        run.saved_job = Some(&pinned);
        run.attempt = Some(tokio::sync::Mutex::new(&mut attempt));
        let completed = target.invoke(run).await.unwrap();
        assert_eq!((completed.live.is_some(), calls()), (round == 0, 1));
    }
    target.channel().retired.store(true, Ordering::Release);
    target.channel().close_if_idle().await.unwrap();
}

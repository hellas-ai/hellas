//! An already funded channel. Only the certified block and the HTTP answer are fixtures.
use super::*;
use commonware_runtime::Clock as _;
use hellas_channel::{
    model::{
        setup::ReadyChannel,
        work::{WorkResult, rpc_content},
    },
    test_support::{
        HANG_GUARD,
        backend::{Backend, Completion, Reply},
        context,
    },
    work::WorkService,
    work_store::{JobTerminal, PaidCertificate},
};
use hellas_rpc::services::work::Work;
use hellas_sdk::{
    ProviderOpen,
    engine::{Completed, ExecutionAttempt, ExecutionTarget, Session},
    paid_client::{PaidWorkOptions, PaidWorkResult, PaidWorkSession},
    paid_provider::MountedWork,
    work_config::WorkConfig,
    work_router::WorkRouter,
};
use hellas_store::content::DiskStore;
use hellas_wire::{Dispatcher as _, ServiceMarker as _, StreamTransport as _, iroh::IrohTransport};
use iroh::{Endpoint, SecretKey};
use std::{
    net::SocketAddr,
    process::Stdio,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::process::{Child, Command};

const PAYER: [u8; 32] = [1; 32];
const SELLER: [u8; 32] = [2; 32];

pub(super) fn address() -> ProviderAddress {
    let node = SecretKey::from_bytes(&SELLER).public();
    ProviderAddress::of(&software_enrollment(0x22, *node.as_bytes())).unwrap()
}

async fn endpoint(key: [u8; 32]) -> Endpoint {
    Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(SecretKey::from_bytes(&key))
        .alpns(vec![Work::ALPN.as_bytes().to_vec()])
        .clear_ip_transports()
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
        .unwrap()
        .bind()
        .await
        .unwrap()
}

fn channel(buyer: &Buyer) -> (PaidChannel, ReadyChannel) {
    let owner = hellas_sdk::identity::principal(&buyer.root)
        .unwrap()
        .party_key();
    let key = paid::client().party_key();
    let parties = PartyKeys::new(owner, key, CoinDelegation::Plain(key));
    let channel = PaidChannel::new(CoinId::from_bytes([1; 32]), paid::fetch_policy(), parties);
    let edge = paid::payment_object_for(*channel.revisions[2].terms());
    let ready = channel
        .descriptor
        .check_ready(&paid::observed_at(0, &edge, None))
        .unwrap();
    (channel, ready)
}

// This fixture starts with both sides already funded and no setup handshake.
async fn funded_book(
    channel: &PaidChannel,
    root: &StoreLocation,
    side: Side,
    content: &DiskStore,
) -> ChannelStore {
    ChannelStore::open_fixture(
        root,
        channel.descriptor.channel().clone(),
        side,
        channel.origin(),
        content.clone(),
        &Secp256k1Verifier::new(),
    )
    .await
    .unwrap()
}

/// The provider outlives every buyer process and records each actual execution.
pub(super) struct Seller {
    server: Endpoint,
    worker: WorkService,
    calls: Arc<AtomicUsize>,
    content: DiskStore,
    serving: tokio::task::JoinHandle<()>,
}

impl Seller {
    pub(super) async fn start(buyer: &Buyer) -> Self {
        Self::with_status(buyer, 200).await
    }

    async fn with_status(buyer: &Buyer, status: u16) -> Self {
        let (channel, ready) = channel(buyer);
        let root = buyer.chain().provider();
        let content = paid::content_store(&root).await;
        let store = funded_book(&channel, &root.child("channels"), Side::B, &content).await;
        content.finish_recovery().await.unwrap();
        let worker = WorkService::new(
            context(),
            paid::endpoint(ready, store, paid::provider()).unwrap(),
        );
        let backend = Backend {
            finish: Completion::Immediate,
            reply: Reply::events(Reply::http(status, "text/plain", CANARIES[1])),
            signer: Arc::new(paid::provider_producer()),
            ..Backend::default()
        };
        let calls = backend.calls.clone();
        let mount = MountedWork::with_backend(backend);
        let peer = SecretKey::from_bytes(&PAYER).public();
        mount
            .mount(
                hellas_wire::peers::PeerId::from_bytes(*peer.as_bytes()),
                &worker,
            )
            .await
            .unwrap();
        let router = WorkRouter::payment(mount, context());
        let server = endpoint(SELLER).await;
        let proof = ProviderOpen::new(
            Arc::new(paid::provider_producer()),
            software_enrollment(0x22, *server.id().as_bytes()),
            None,
        )
        .unwrap();
        let listening = server.clone();
        let serving = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Some(incoming) = listening.accept().await {
                let (router, proof) = (router.clone(), proof.clone());
                connections.spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    let wire = IrohTransport::new(connection);
                    let Ok(service) = router.accept_iroh(&wire, proof).await else {
                        return;
                    };
                    let service = Arc::new(service);
                    let mut calls = tokio::task::JoinSet::new();
                    while let Ok(Some(inbound)) = wire.accept().await {
                        let service = service.clone();
                        calls.spawn(async move {
                            let _ = service.dispatch(inbound).await;
                        });
                    }
                });
            }
        });
        Self {
            server,
            worker,
            calls,
            content,
            serving,
        }
    }

    pub(super) async fn connect(&self, buyer: &Buyer) -> Client {
        Client::open(buyer, self.server.bound_sockets()).await
    }

    pub(super) async fn check(&self, count: usize) -> Option<PaidCertificate> {
        assert_eq!(self.calls.load(Ordering::SeqCst), count);
        self.worker
            .with_state(|state| {
                assert_eq!(
                    state.ledger(Side::A).credited_cumulative(),
                    count as u64 * paid::PRICE
                );
                assert_eq!(state.terminals().count(), count);
                state.last_payment(Side::A)
            })
            .await
            .unwrap()
    }

    pub(super) async fn close(self) {
        self.server.close().await;
        self.serving.await.unwrap();
        self.worker.close().await.unwrap();
        self.content.close().await;
    }
}

pub(super) struct Client {
    session: PaidWorkSession,
    endpoint: Endpoint,
    content: DiskStore,
}
impl Client {
    async fn open(buyer: &Buyer, provider_addrs: Vec<SocketAddr>) -> Self {
        let (channel, ready) = channel(buyer);
        let chain = buyer.chain();
        let content = paid::content_store(&chain.client()).await;
        let journals = chain.client_journals(&address().to_string());
        let store = funded_book(&channel, &journals, Side::A, &content).await;
        content.finish_recovery().await.unwrap();
        let payer = paid::endpoint(ready.clone(), store, paid::client()).unwrap();
        let client = paid::client_service(payer, ready).await;
        let options = PaidWorkOptions {
            content: content.clone(),
            config: WorkConfig { chain },
            provider: address(),
            provider_addrs,
            apple_policy: Default::default(),
            assurance: Assurance::ProducerSigned,
            expected_price: paid::PRICE,
            acceptance: Default::default(),
            timeout: Some(Duration::from_secs(20)),
            context: Arc::new(context()),
        };
        let endpoint = endpoint(PAYER).await;
        let mut policy = paid::provider_policy();
        policy.invocation_policy = paid::fetch_policy();
        let session = PaidWorkSession::for_test(
            options,
            endpoint.clone(),
            channel.revisions[2].setup_id(),
            channel.descriptor,
            policy,
            client,
        );
        Self {
            session,
            endpoint,
            content,
        }
    }

    pub(super) async fn submit_unreported(
        &mut self,
        job: &Job,
        attempt: &mut ExecutionAttempt,
    ) -> PaidWorkResult {
        let target = ExecutionTarget {
            network: paid::network(),
            provider: address(),
        };
        attempt.bind_target(target).await.unwrap();
        let signer = devnet::client_producer();
        let (session, held) = (&mut self.session, Some(&mut *attempt));
        let live = engine::buy(session, job, &signer, Default::default(), held).await;
        let live = live.unwrap();
        let response = live.output.artifacts[0].bytes.as_bytes();
        assert!(contains(response, CANARIES[3]));
        live
    }

    pub(super) async fn submit(
        &mut self,
        job: &Job,
        attempt: &mut ExecutionAttempt,
    ) -> PaidWorkResult {
        let live = self.submit_unreported(job, attempt).await;
        checkpoint("before-report");
        attempt.reported().await.unwrap();
        checkpoint("reported");
        let payment = attempt.inspect().await.unwrap().payment;
        let paid = [Payment::Unpaid, Payment::Paid][usize::from(live.payable)];
        assert_eq!(payment, paid);
        live
    }

    pub(super) async fn close(mut self) {
        self.session.shutdown().await;
        self.endpoint.close().await;
        self.content.close().await;
    }
}

#[tokio::test]
async fn a_verified_unpaid_response_stays_unpaid_on_replay() {
    let (_dir, buyer) = Buyer::fresh().await;
    let job = job("rate limited");
    let id = buyer
        .select(address(), &job, ContinueOrStart)
        .await
        .unwrap();
    let path = buyer.path(address(), &job, id);
    let mut attempt = path.reopen().await.unwrap();
    let seller = Box::pin(Seller::with_status(&buyer, 429)).await;
    let mut client = Box::pin(seller.connect(&buyer)).await;
    let result = client.submit(&job, &mut attempt).await;
    client.close().await;
    assert_eq!(seller.calls.load(Ordering::SeqCst), 1);
    seller
        .worker
        .with_state(|state| assert_eq!(state.ledger(Side::A).credited_cumulative(), 0))
        .await
        .unwrap();
    seller.close().await;
    drop(attempt);
    let attempt = path.reopen().await.unwrap();
    let facts = attempt.inspect().await.unwrap();
    assert_eq!(facts.payment, Payment::Unpaid);
    let (replay, _) = attempt.replay(None).await.unwrap().unwrap();
    assert_eq!(replay.transcript, result.transcript);
    assert_eq!(replay.paid.unwrap().price, 0);
}

pub(super) const ROOT: &str = "HELLAS_CATALOG_CHILD";
const PHASE: &str = "HELLAS_CATALOG_PHASE";
const ACK: &str = "lost_ack_recovers_original_bytes_without_a_new_charge";
const SELECT: &str = "two_process_default_selection_reserves_once_and_buy_again_advances";

pub(super) fn child(root: &Path, case: &str, phase: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    let log = std::fs::File::create(root.join(format!("{phase}.log"))).unwrap();
    let tmp = root.join("scratch");
    std::fs::create_dir_all(&tmp).unwrap();
    cmd.args(["--exact", case, "--nocapture"])
        .env(ROOT, root)
        .env(PHASE, phase)
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .env("SQLITE_TMPDIR", &tmp)
        .stdout(Stdio::from(log))
        .stderr(std::fs::File::create(root.join(format!("{phase}.err"))).unwrap())
        .kill_on_drop(true);
    cmd
}

pub(super) async fn wait(
    root: &Path,
    phase: &str,
    child: &mut Child,
    marker: &str,
    timeout: Duration,
) {
    let clock = context();
    let until = clock.current() + timeout;
    while !root.join(marker).exists() {
        assert!(
            child.try_wait().unwrap().is_none() && clock.current() < until,
            "{phase}: {}",
            std::fs::read_to_string(root.join(format!("{phase}.err"))).unwrap()
        );
        clock.sleep(Duration::from_millis(10)).await;
    }
}

pub(super) async fn kill(child: &mut Child) {
    child.kill().await.unwrap();
    let status = child.wait().await.unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9)
    );
}

fn checkpoint(point: &str) {
    if std::env::var(PHASE).as_deref() == Ok(point) {
        let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
        std::fs::write(root.join("stopped"), point).unwrap();
        loop {
            std::thread::park();
        }
    }
}

pub(super) async fn reader(chain: &ChainDir) -> sqlx::SqliteConnection {
    use sqlx::Connection as _;
    let db = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(chain.client().join("operations.sqlite"))
        .read_only(true);
    sqlx::SqliteConnection::connect_with(&db).await.unwrap()
}

pub(super) async fn selection_race() {
    let job = job("once");
    if let Some(root) = std::env::var_os(ROOT) {
        let root = PathBuf::from(root);
        let buyer = Buyer::new(&root).await;
        let target = paid_target(&buyer.node, buyer.chain(), address()).await;
        let phase = std::env::var(PHASE).unwrap();
        std::fs::write(root.join(format!("ready-{phase}")), []).unwrap();
        let clock = context();
        while !root.join("start").exists() {
            clock.sleep(Duration::from_millis(1)).await;
        }
        let id = buyer
            .node
            .select_paid(&target, &job, ContinueOrStart)
            .await
            .unwrap();
        let pending = root.join(format!("{phase}.writing"));
        std::fs::write(&pending, id.to_string()).unwrap();
        std::fs::rename(pending, root.join(&phase)).unwrap();
        std::future::pending::<()>().await;
    }
    let (directory, buyer) = Buyer::fresh().await;
    let root = directory.path();
    let mut children =
        ["first", "second"].map(|name| (name, child(root, SELECT, name).spawn().unwrap()));
    for (name, process) in &mut children {
        wait(root, name, process, &format!("ready-{name}"), HANG_GUARD).await;
    }
    std::fs::write(root.join("start"), []).unwrap();
    for (name, process) in &mut children {
        wait(root, name, process, name, HANG_GUARD).await;
        kill(process).await;
    }
    let select = async |intent| buyer.select(address(), &job, intent).await.unwrap();
    let id = select(ContinueOrStart).await;
    for (name, _) in children {
        assert_eq!(
            std::fs::read_to_string(root.join(name)).unwrap(),
            id.to_string()
        );
    }
    let counts = sqlx::query_file!("queries/counts.sql")
        .fetch_one(&mut reader(&buyer.chain()).await)
        .await
        .unwrap();
    assert_eq!((counts.operations, counts.completions), (1, 0));
    let path = buyer.path(address(), &job, id);
    let mut attempt = path.reopen().await.unwrap();
    let facts = attempt.inspect().await.unwrap();
    assert!(!facts.target_bound && !facts.channel_bound);
    let (seller, mut client) = buyer.connect().await;
    client.submit(&job, &mut attempt).await;
    drop(attempt);
    assert_eq!(select(ContinueOrStart).await, id);
    let next = select(BuyAgain).await;
    assert_ne!(next, id);
    assert_eq!(select(ContinueOrStart).await, next);
    seller.check(1).await;
    client.close().await;
    seller.close().await;
}

async fn submit_child(root: PathBuf, job: &Job) {
    use sqlx::Connection as _;
    let phase = std::env::var(PHASE).unwrap();
    if matches!(phase.as_str(), "metadata" | "purge") {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .init();
    }
    let buyer = Buyer::new(&root).await;
    let id = std::env::var("OPERATION").unwrap().parse().unwrap();
    let addresses = serde_json::from_str(&std::env::var("SELLER_ADDRS").unwrap()).unwrap();
    let mut path = buyer.path(address(), job, id);
    if phase == "metadata" {
        path = path.without_result();
    }
    let mut attempt = path.open().await.unwrap();
    let mut client = Box::pin(Client::open(&buyer, addresses)).await;
    hellas_channel::test_support::PAID_STEP
        .set(checkpoint)
        .unwrap();
    client.submit(job, &mut attempt).await;
    if phase == "metadata" {
        assert!(!attempt.inspect().await.unwrap().result_available);
        checkpoint("metadata");
    }
    // This reader sees the result. Purging must commit its deletion but cannot yet
    // remove the old page from the log. Die with both connections still open.
    assert_eq!(phase, "purge");
    let mut db = reader(&buyer.chain()).await;
    let mut read = db.begin().await.unwrap();
    let count = sqlx::query_file!("queries/counts.sql")
        .fetch_one(&mut *read)
        .await
        .unwrap();
    assert_eq!(count.completions, 1);
    assert!(matches!(
        attempt.purge_result().await,
        Err(ExecutionError::Purchase(PurchaseError::Busy))
    ));
    assert!(!attempt.inspect().await.unwrap().result_available);
    checkpoint("purge");
}

pub(super) async fn interruptions() {
    let job = job(CANARIES[0]);
    assert!(contains(&job.canonical_bytes(), CANARIES[2]));
    if let Some(root) = std::env::var_os(ROOT) {
        return Box::pin(submit_child(root.into(), &job)).await;
    }
    for point in [
        "before-sign",
        "signed",
        "before-send",
        "acceptance-reply",
        "verified",
        "before-payment",
        "certificate",
        "payment-reply",
        "before-report",
        "reported",
        "metadata",
        "purge",
    ] {
        Box::pin(interrupt(point, &job)).await;
    }
}

async fn stopped(root: &Path, seller: &Seller, id: OperationId, point: &str) -> Child {
    let mut process = child(root, ACK, point)
        .env("OPERATION", id.to_string())
        .env(
            "SELLER_ADDRS",
            serde_json::to_string(&seller.server.bound_sockets()).unwrap(),
        )
        .spawn()
        .unwrap();
    wait(root, point, &mut process, "stopped", HANG_GUARD).await;
    process
}

async fn not_deliverable(attempt: &mut ExecutionAttempt) {
    assert!(attempt.replay(None).await.unwrap().is_none());
    assert!(matches!(
        attempt.reported().await,
        Err(ExecutionError::RecoveryRequired)
    ));
}

fn signed_result(terminal: &JobTerminal) -> WorkResult {
    let TerminalOutcome::Certified { signed_result, .. } = &terminal.outcome else {
        panic!("paid terminal")
    };
    signed_result.0
}

fn check_replay(result: Completed, signed: WorkResult) {
    assert_eq!(result.work_id, signed.work_id);
    assert_eq!(
        result.output.content_id().unwrap().digest(),
        signed.canonical_output_digest
    );
    assert_eq!(
        ContentRef::for_bytes(&result.transcript),
        rpc_content(signed.transcript_content)
    );
    assert_eq!(result.paid.unwrap().price, paid::PRICE);
}

#[tokio::test]
async fn later_payment_covers_a_lost_reply_after_pruning() {
    let (directory, buyer) = Buyer::fresh().await;
    let root = directory.path();
    let seller = Box::pin(Seller::start(&buyer)).await;
    let job = &job(CANARIES[0]);
    let first = buyer.select(address(), job, ContinueOrStart).await.unwrap();
    let mut process = stopped(root, &seller, first, "payment-reply").await;
    kill(&mut process).await;
    let original = seller.check(1).await.unwrap().work_id;
    let mut client = Box::pin(seller.connect(&buyer)).await;
    let mut payer = client.session.worker().payer();
    let (terminal, signed) = payer
        .with_state(|state| {
            let t = state.terminal_by_id(original).unwrap();
            (
                PurchaseTerminal::from_terminal(t).unwrap(),
                signed_result(t),
            )
        })
        .await
        .unwrap();

    // A local certificate alone must leave the handoff registered.
    let tracking = PurchaseTracking::new(
        &buyer.chain().client_journals(&address().to_string()),
        Digest::from_bytes(terminal.channel),
        Digest::from_bytes(terminal.request),
    );
    tracking.publish(terminal).unwrap();
    let open = async |id| buyer.path(address(), job, id).reopen().await.unwrap();
    let mut pending = open(first).await;
    not_deliverable(&mut pending).await;

    let second = buyer.select(address(), job, BuyAgain).await.unwrap();
    let second_work = client.submit(job, &mut open(second).await).await.work_id;
    assert_ne!(second_work, original);
    assert_eq!(seller.check(2).await.unwrap().work_id, second_work);
    let payment = paid::payment_object_for(*client.session.descriptor().channel().payment_terms());
    payer
        .observe(&paid::observed_at(paid::HORIZON, &payment, None))
        .await
        .unwrap();
    payer
        .with_state(|state| {
            assert_eq!(state.banked_cumulative(Side::A), 2 * paid::PRICE);
            assert!(state.payment(original).is_none());
            assert!(state.payment(second_work).is_some());
        })
        .await
        .unwrap();
    // A handle held across B must check the handoff even with an outcome.
    let mut stale = terminal;
    stale.nonce += 1;
    tracking.publish(stale).unwrap();
    let session = Session::Paid(&mut client.session);
    assert!(matches!(
        session.recover(&mut pending).await,
        Err(ExecutionError::Purchase(PurchaseError::Identity))
    ));
    tracking.publish(terminal).unwrap();
    drop(pending);
    client.close().await;
    seller.close().await;

    for reported in [false, true] {
        let mut attempt = open(first).await;
        let facts = attempt.inspect().await.unwrap();
        assert_eq!((facts.payment, facts.reported), (Payment::Paid, reported));
        check_replay(attempt.replay(None).await.unwrap().unwrap().0, signed);
        attempt.reported().await.unwrap();
        assert!(!tracking.registered().unwrap());
    }
}

async fn interrupt(point: &str, job: &Job) {
    let (directory, buyer) = Buyer::fresh().await;
    let root = directory.path();
    let seller = Box::pin(Seller::start(&buyer)).await;
    let retain = point != "metadata";
    let id = if retain {
        buyer.select(address(), job, ContinueOrStart).await.unwrap()
    } else {
        OperationId::generate().unwrap()
    };
    let mut path = buyer.path(address(), job, id);
    if !retain {
        path = path.without_result();
    }
    let mut process = stopped(root, &seller, id, point).await;
    let wal = buyer.chain().client().join("operations.sqlite-wal");
    if !retain || point == "purge" {
        // The child is still alive. Scan both homes, the open database and
        // WAL, SQLite's temporary directory, stdout with trace logs and stderr.
        assert!(wal.metadata().unwrap().len() > 0);
        assert!(root.join(format!("{point}.log")).metadata().unwrap().len() > 0);
        assert_eq!(mentions_private_bytes(root), retain);
    }
    kill(&mut process).await;
    let prior = path.record().await.unwrap();
    assert_eq!(prior.nonce, Some(1u64.to_be_bytes().into()));
    let request: [u8; 32] = prior.request.unwrap().try_into().unwrap();
    let resumable = matches!(
        point,
        "before-sign" | "signed" | "before-send" | "acceptance-reply" | "verified"
    );
    let reported = matches!(point, "reported" | "metadata" | "purge");
    let charged = reported || matches!(point, "before-report" | "payment-reply");
    let available = retain && point != "purge";
    // Compare each restart with both sides' pre-crash certificates.
    let mut certificate = seller
        .worker
        .with_state(|s| s.last_payment(Side::A))
        .await
        .unwrap();
    assert_eq!(certificate.is_some(), charged, "{point}");
    for retry in 0..2 {
        let mut attempt = path.reopen().await.unwrap();
        let mut client = Box::pin(seller.connect(&buyer)).await;
        let saved = client
            .session
            .with_state(|s| s.last_payment(Side::A))
            .await
            .unwrap();
        let before = attempt.inspect().await.unwrap();
        let resume = retry == 0 && resumable;
        let signed = retry == 1 || charged || point == "certificate";
        assert_eq!(before.result_available, available && !resume, "{point}");
        assert_eq!(saved.is_some(), signed, "{point}");
        if retry == 0 && matches!(point, "before-payment" | "certificate" | "payment-reply") {
            not_deliverable(&mut attempt).await;
        }
        let facts = Session::Paid(&mut client.session)
            .recover(&mut attempt)
            .await
            .unwrap();
        if resume {
            assert_eq!(facts.payment, Payment::Pending);
            client.submit(job, &mut attempt).await;
        } else {
            assert_eq!(facts.payment, Payment::Paid);
            assert_eq!(facts.reported, retry == 1 || reported, "{point}");
        }
        let charged = seller.check(1).await.unwrap();
        for original in saved.into_iter().chain(certificate) {
            assert_eq!(charged, original, "{point}");
        }
        certificate = Some(charged);
        let work = charged.work_id;
        assert_eq!(attempt.inspect().await.unwrap().work, Some(work));
        let signed = client
            .session
            .with_state(|s| {
                assert_eq!(s.proposal_nonce_high_water(Side::A), 1);
                assert_eq!(s.payment(work), Some(charged));
                let terminal = s.terminal_by_id(work).unwrap();
                let original = terminal.proposal.authorization.request_commitment;
                assert_eq!(original.as_bytes(), &request);
                signed_result(terminal)
            })
            .await
            .unwrap();
        if available {
            check_replay(attempt.replay(None).await.unwrap().unwrap().0, signed);
            attempt.reported().await.unwrap();
        } else {
            assert!(matches!(
                attempt.replay(None).await,
                Err(ExecutionError::ResultUnavailable)
            ));
            if point == "purge" {
                attempt.purge_result().await.unwrap();
                assert_eq!(wal.metadata().unwrap().len(), 0);
            }
            assert!(!mentions_private_bytes(root));
        }
        if retain {
            let found = buyer.node.find_paid(job).await.unwrap();
            assert_eq!(found, Some((id, address())));
        }
        client.close().await;
    }
    seller.close().await;
}

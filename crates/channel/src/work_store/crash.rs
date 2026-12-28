//! Kill the writer while it still owns its SQLite connection and OS lock.
use super::{
    ChannelRecord, ChannelStateError, ChannelStore, JobPhase, SetupRecord, SetupStore,
    StorageError, WorkStoreError, facts::Facts,
};
use crate::model::work::work_id;
pub(super) use crate::test_support::crash::pause;
use crate::test_support::crash::{arm, armed, child, copy_tree, finish, kill_at, launch};
use crate::test_support::{channel as fx, current, transport::transport_pair};
use crate::work::WorkService;
use StorageError::{Locked, Poisoned};
use WorkStoreError::Storage;
use hellas_auth::assert_err;
use hellas_kernel::{Secp256k1Verifier, Side};
use hellas_private::StoreLocation;
use hellas_rpc::services::work::WorkClientImpl;
use prost::Message as _;
use std::{
    fs,
    path::{Path, PathBuf},
};

async fn open(path: &Path, side: Side) -> ChannelStore {
    fx::store_at(path, &fx::ready(), side, fx::CURSOR).await
}

async fn setup(path: &Path) -> SetupStore {
    fx::open_setup_store(path, fx::network(), fx::setup_offer().edge(), Side::B).await
}

#[tokio::test]
async fn the_durability_configuration_is_pinned() {
    use hellas_private::Durability::{Crash, Power};
    assert_eq!(hellas_private::Durability::default(), Crash);
    for (durability, synchronous) in [(Crash, 1), (Power, 2)] {
        let dir = tempfile::tempdir().unwrap();
        let root = StoreLocation::for_test(dir.path()).with_durability(durability);
        let mut facts = Facts::open(&root, "writer", true).await.unwrap();
        assert_eq!(facts.synchronous_for_test().await, synchronous);
        #[expect(clippy::disallowed_methods, reason = "connection-specific SQLite settings")]
        let settings: (String, i64, i64, i64) = sqlx::query_as(
            "SELECT * FROM pragma_journal_mode, pragma_secure_delete, pragma_busy_timeout, pragma_foreign_keys"
        ).fetch_one(facts.connection().unwrap()).await.unwrap();
        assert_eq!(settings, ("wal".into(), 1, 5000, 1));
        #[cfg(target_os = "macos")]
        {
            #[expect(
                clippy::disallowed_methods,
                reason = "connection-specific SQLite settings"
            )]
            let flush: i64 = sqlx::query_scalar("PRAGMA fullfsync")
                .fetch_one(facts.connection().unwrap())
                .await
                .unwrap();
            assert_eq!(flush, i64::from(durability == Power));
        }
    }
}

pub(super) async fn before_write(
    connection: &mut sqlx::SqliteConnection,
) -> Result<(), StorageError> {
    if armed("disk-full") {
        // Exhaust actual SQLite pages during a production statement.
        #[expect(clippy::disallowed_methods, reason = "test-only page limit and DDL on the active writer")]
        sqlx::raw_sql("CREATE TABLE fill(x BLOB);
            CREATE TRIGGER full_setup AFTER UPDATE ON setup BEGIN INSERT INTO fill VALUES(zeroblob(1048576)); END;
            CREATE TRIGGER full_work AFTER INSERT ON paid_work BEGIN INSERT INTO fill VALUES(zeroblob(1048576)); END;
            PRAGMA max_page_count=1;")
            .execute(connection).await?;
    }
    Ok(())
}

fn assert_full(error: WorkStoreError) {
    let WorkStoreError::Storage(StorageError::Sqlx(sqlx::Error::Database(db))) = error else {
        panic!("unexpected error: {error}");
    };
    assert_eq!(db.code().as_deref(), Some("13"));
}

#[tokio::test]
async fn setup_generation_fences_a_stale_writer() {
    let root = tempfile::tempdir().unwrap();
    let mut stale = setup(root.path()).await;
    let mut db = Facts::open(stale.root(), "outside", false).await.unwrap();
    #[expect(clippy::disallowed_methods, reason = "simulate a competing generation")]
    sqlx::query("UPDATE setup SET generation = x'0000000000000001'")
        .execute(db.connection().unwrap())
        .await
        .unwrap();
    let [offer, ..] = fx::provider_setup_records();
    assert_err!(
        stale.commit(offer, &Secp256k1Verifier::new()).await,
        Storage(Poisoned)
    );
    assert_eq!(stale.revision(), 0);
    assert!(stale.state().bundle().is_none());
    assert!(stale.check_authority().is_err());
    stale.close().await;
    let recovered = setup(root.path()).await;
    assert_eq!(recovered.revision(), 1);
    assert!(recovered.state().bundle().is_none());
}

struct HoldAck;
impl crate::work_close::TxSink for HoldAck {
    async fn submit(
        &self,
        tx: hellas_kernel::Tx,
    ) -> Result<hellas_rpc::SubmitTxOutcome, crate::work_close::BlockSourceError> {
        assert_eq!(Some(tx), fx::setup_revisions()[2].open());
        pause("before-ack");
        panic!("unexpected submission");
    }
}

#[tokio::test]
async fn paid_transaction_kill_points_preserve_the_armed_revision() {
    let verifier = Secp256k1Verifier::new();
    let [offer, signed, armed] = fx::provider_setup_records();
    let edge = fx::setup_offer().edge();
    if let Some((root, _, cut)) = child() {
        let mut store = setup(&root).await;
        store.commit(offer, &verifier).await.unwrap();
        store.commit(signed, &verifier).await.unwrap();
        arm(cut.clone());
        let result = store.commit(armed, &verifier).await.map(|_| ());
        match cut.as_str() {
            "disk-full" => {
                assert_full(result.unwrap_err());
                assert_eq!(store.state().revision(), Some(2));
                assert_err!(store.check_authority(), Storage(Poisoned));
                pause("disk-full");
            }
            "cold-open" => {
                result.unwrap();
                store.close().await;
                setup(&root).await;
            }
            "before-ack" => {
                result.unwrap();
                let read = fx::setup_read(store.state(), 1, None);
                crate::work_open::advance_setup(&read, &HoldAck, &mut store, &verifier, current())
                    .await
                    .unwrap();
            }
            _ => panic!("missed kill point: {result:?}"),
        }
        panic!("missed {cut}");
    }
    for cut in [
        "before-commit",
        "after-commit",
        "before-ack",
        "cold-open",
        "disk-full",
    ] {
        let (root, child) = launch(
            "work_store::crash::paid_transaction_kill_points_preserve_the_armed_revision",
            "setup",
            cut,
        );
        let location = StoreLocation::for_test(root.path());
        let contender = SetupStore::open(&location, fx::network(), edge, Side::B, &verifier).await;
        finish(child);
        assert_err!(contender, Storage(Locked { .. }));
        let committed = !matches!(cut, "before-commit" | "disk-full");
        let expected = fx::setup_revisions()[if committed { 2 } else { 1 }].encode();
        let SetupRecord::ArmedBundle {
            close_descriptor, ..
        } = &armed
        else {
            unreachable!()
        };
        for _ in 0..2 {
            let mut store =
                SetupStore::open_existing(&location, fx::network(), edge, Side::B, &verifier)
                    .await
                    .unwrap();
            let state = store.state();
            assert_eq!(state.open_submission_pending(), cut == "before-ack");
            assert_eq!(state.bundle_bytes().unwrap(), expected);
            assert_eq!(
                state.close_descriptor(),
                committed.then_some(close_descriptor.as_ref())
            );
            if !committed {
                let result = store
                    .commit(SetupRecord::OpenSubmissionStarted, &verifier)
                    .await;
                assert_err!(
                    result,
                    WorkStoreError::Setup(super::SetupStateError::WrongStage {
                        revision: Some(2),
                        ..
                    })
                );
            }
            store.close().await;
        }
    }
}

#[tokio::test]
async fn verified_unpaid_survives_restart_and_ack_retry() {
    if let Some((root, _, cut)) = child() {
        let mut job = fx::checked_job().await;
        fs::write(
            root.join("paths"),
            serde_json::to_vec(&[job.client_root.path(), job.provider_root.path()]).unwrap(),
        )
        .unwrap();
        if cut != "before-ack" {
            arm(cut.clone());
        }
        let request = job.client.pay(job.id, current()).await.unwrap();
        fs::write(root.join("sent"), request.encode_to_vec()).unwrap();
        // Arm only the provider's commit. No acknowledgement can have left
        // its handler, but the debit and credit are both durable.
        if cut == "before-ack" {
            arm("after-commit".into());
        }
        let (client, server) = transport_pair();
        let _serving = fx::serve_work(server, job.service);
        let _reply = WorkClientImpl::new(client)
            .admit_certificate(request)
            .await
            .unwrap();
        panic!("missed payment kill point");
    }
    for cut in ["before-commit", "after-commit", "before-ack"] {
        let root = kill_at(
            "work_store::crash::verified_unpaid_survives_restart_and_ack_retry",
            "payment",
            cut,
        );
        let [buyer, seller]: [PathBuf; 2] =
            serde_json::from_slice(&fs::read(root.path().join("paths")).unwrap()).unwrap();
        let ready = fx::ready();
        let id = work_id(ready.channel(), &fx::authorization());
        let mut original = fs::read(root.path().join("sent")).ok();
        assert_eq!(original.is_some(), cut == "before-ack");
        let copy = tempfile::tempdir().unwrap();
        let copied = [copy.path().join("buyer"), copy.path().join("seller")];
        copy_tree(&buyer, &copied[0]);
        copy_tree(&seller, &copied[1]);
        // Retry twice from the original kill state, then from a settled retry.
        for (buyer, seller, retried) in [
            (&copied[0], &copied[1], false),
            (&buyer, &seller, false),
            (&buyer, &seller, true),
        ] {
            let payer = open(buyer, Side::A).await;
            let payee = open(seller, Side::B).await;
            for (store, paid) in [
                (&payer, cut != "before-commit"),
                (&payee, cut == "before-ack"),
            ] {
                let expected = if retried || paid { fx::PRICE } else { 0 };
                assert_eq!(
                    store.state().ledger(Side::A).credited_cumulative(),
                    expected
                );
                assert_eq!(store.state().proposal_nonce_high_water(Side::A), 1);
            }
            if !retried && cut == "before-commit" {
                let verified = payer.state().job_by_id(id).unwrap();
                assert_eq!(verified.phase(), JobPhase::Verified);
                assert!(verified.result().is_some());
            }
            let contents = [payer.content_store(), payee.content_store()];
            let mut client = fx::endpoint(ready.clone(), payer, fx::client()).unwrap();
            let provider = fx::endpoint(ready.clone(), payee, fx::provider()).unwrap();
            let service = WorkService::new(crate::test_support::context(), provider);
            let request = client.pay(id, current()).await.unwrap();
            assert_eq!(
                &request.encode_to_vec(),
                original.get_or_insert_with(|| request.encode_to_vec())
            );
            let (transport, server) = transport_pair();
            let serving = fx::serve_work(server, service.clone());
            let response = WorkClientImpl::new(transport)
                .admit_certificate(request)
                .await
                .unwrap();
            assert_eq!(client.acknowledged(id, &response).unwrap(), fx::PRICE);
            fx::stop(serving).await;
            for state in [
                client.state().clone(),
                service.with_state(Clone::clone).await.unwrap(),
            ] {
                assert_eq!(state.banked_cumulative(Side::A), fx::PRICE);
                assert_eq!(state.last_payment(Side::A).unwrap().work_id, id);
            }
            for content in contents {
                content.close().await;
            }
        }
    }
}

async fn close(store: &mut ChannelStore) {
    store.content_store().close().await;
    store.close().await.unwrap();
}

#[tokio::test]
async fn cold_open_cannot_repeat_a_durable_start() {
    let id = work_id(fx::ready().channel(), &fx::authorization());
    let start = ChannelRecord::JobRunning { work_id: id };
    if let Some((root, step, cut)) = child() {
        let mut store = open(&root, Side::B).await;
        assert_eq!(fx::accept(&mut [&mut store]).await, id);
        if step == "expiry" {
            // The observer committed the cursor but no live expiry decision.
            let height = fx::deadlines().payment.get() + 1;
            fx::commit(
                &mut store,
                ChannelRecord::Anchored {
                    height,
                    payload: fx::payload_at(height),
                    pending: None,
                    recent: false,
                },
            )
            .await;
            close(&mut store).await;
            arm(cut);
            open(&root, Side::B).await;
        } else {
            arm(cut);
            fx::commit(&mut store, start).await;
        }
        panic!("missed {step} kill point");
    }
    for step in ["start", "expiry"] {
        for cut in ["before-commit", "after-commit"] {
            let root = kill_at(
                "work_store::crash::cold_open_cannot_repeat_a_durable_start",
                step,
                cut,
            );
            let copy = tempfile::tempdir().unwrap();
            copy_tree(root.path(), copy.path());
            for path in [copy.path(), root.path()] {
                let mut store = open(path, Side::B).await;
                assert_eq!(store.state().proposal_nonce_high_water(Side::A), 1);
                if step == "expiry" {
                    assert!(matches!(
                        store.state().terminal_by_id(id).unwrap().outcome,
                        super::TerminalOutcome::Expired { .. }
                    ));
                    assert_eq!(store.state().ledger(Side::A).released_unpaid(), 0);
                } else {
                    let phase = |s: &ChannelStore| s.state().job_by_id(id).unwrap().phase();
                    assert_eq!(
                        store.state().job_is_indeterminate(id),
                        cut == "after-commit"
                    );
                    if cut == "before-commit" {
                        assert_eq!(phase(&store), JobPhase::Accepted);
                        store.load_retained_input(id).await.unwrap();
                        fx::commit(&mut store, start.clone()).await;
                    }
                    assert_eq!(phase(&store), JobPhase::Running);
                }
                close(&mut store).await;
            }
        }
    }
}

fn proposal() -> ChannelRecord {
    let authorization = fx::authorization();
    let id = work_id(fx::ready().channel(), &authorization);
    ChannelRecord::JobProposed {
        authorization,
        client_signature: fx::client().sign(fx::job_consent(id, Side::A)),
        selection: None,
        prepared_input: fx::bundle_bytes(fx::NONCE).into(),
        retained_tree: None,
    }
}

#[tokio::test]
async fn paid_work_stages_content_before_commit_and_rolls_back_on_full_disk() {
    use hellas_store::content::ScopeKind;
    let ready = fx::ready();
    let channel = ready.channel();
    let auth = fx::authorization();
    let id = work_id(channel, &auth);
    if let Some((root, _, cut)) = child() {
        let mut store = open(&root, Side::A).await;
        fx::seed_content(&mut store, auth, fx::bundle_bytes(fx::NONCE).into()).await;
        let (_, scope) = store.invocation_content(id).unwrap();
        let ScopeKind::Work { closure, .. } = scope.kind else {
            unreachable!()
        };
        let tree = crate::content::job_tree(&closure, None).unwrap();
        fs::write(root.join("tree"), &tree.objects.last().unwrap().1).unwrap();
        arm(cut);
        let result = store.commit(proposal(), &Secp256k1Verifier::new()).await;
        assert_full(result.unwrap_err());
        assert_eq!(store.state().proposal_nonce_high_water(Side::A), 0);
        assert_err!(store.check_authority(), Storage(Poisoned));
        pause("disk-full");
        panic!("missed paid work kill point");
    }
    for cut in ["before-commit", "after-commit", "disk-full"] {
        let (root, child) = launch(
            "work_store::crash::paid_work_stages_content_before_commit_and_rolls_back_on_full_disk",
            "propose",
            cut,
        );
        let contender = ChannelStore::retained_status(
            &StoreLocation::for_test(root.path()),
            channel,
            Side::A,
            &Secp256k1Verifier::new(),
        )
        .await;
        finish(child);
        assert_err!(contender, Storage(Locked { .. }));
        let tree = fs::read(root.path().join("tree")).unwrap();
        let object = hellas_rpc::ContentRef::for_bytes(&tree);
        let staged = root
            .path()
            .join("content/staging")
            .join(format!("{}-{id}", channel.id()))
            .join(object.id().to_string());
        assert_eq!(fs::read(staged).unwrap(), tree);
        let committed = cut == "after-commit";
        for _ in 0..2 {
            let mut store = open(root.path(), Side::A).await;
            let state = store.state();
            assert_eq!(
                state.proposal_nonce_high_water(Side::A),
                u64::from(committed)
            );
            assert_eq!(state.pending_proposal(), committed.then_some(id));
            assert_eq!(
                state.retained_roots().get(&id),
                committed.then_some(&object)
            );
            if committed {
                store.load_retained_input(id).await.unwrap();
            }
            close(&mut store).await;
        }
    }
}

#[tokio::test]
async fn purchase_is_published_before_pruning_and_spent_nonce_survives_an_empty_book() {
    use super::channel::purchase::{PurchaseDisposition, PurchaseTracking};
    let ready = fx::ready();
    let auth = fx::authorization();
    let channel = ready.channel().id();
    let id = work_id(ready.channel(), &auth);
    let tracking = |path: &std::path::Path| {
        PurchaseTracking::new(
            &StoreLocation::for_test(path),
            channel,
            auth.request_commitment,
        )
    };
    let prune = fx::deadlines().payment.get() + 1;
    if let Some((root, _, cut)) = child() {
        let mut store = open(&root, Side::A).await;
        let tracking = tracking(&root);
        tracking.register().unwrap();
        fx::accept(&mut [&mut store]).await;
        fx::advance(&mut store, fx::deadlines().terminal.get() + 1).await;
        assert!(store.state().terminal_by_id(id).is_some());
        assert!(tracking.read().unwrap().is_none());
        arm(cut);
        fx::advance(&mut store, prune).await;
        panic!("missed pruning kill point");
    }
    for cut in ["before-commit", "after-commit"] {
        let root = kill_at(
            "work_store::crash::purchase_is_published_before_pruning_and_spent_nonce_survives_an_empty_book",
            "prune",
            cut,
        );
        let published = tracking(root.path()).read().unwrap().unwrap();
        assert_eq!(published.work, *id.as_bytes());
        assert_eq!(published.disposition, PurchaseDisposition::Unpaid);
        for _ in 0..2 {
            let mut store = open(root.path(), Side::A).await;
            let state = store.state();
            assert_eq!(state.terminal_by_id(id).is_none(), cut == "after-commit");
            assert_eq!(state.proposal_nonce_high_water(Side::A), 1);
            if cut == "after-commit" {
                assert_eq!(state.jobs().len() + state.terminals().len(), 0);
                fx::seed_content(&mut store, auth, fx::bundle_bytes(fx::NONCE).into()).await;
                let replay = store.commit(proposal(), &Secp256k1Verifier::new()).await;
                assert_err!(
                    replay,
                    WorkStoreError::Channel(ChannelStateError::StaleNonce {
                        nonce: 1,
                        high_water: 1
                    })
                );
            }
            close(&mut store).await;
        }
    }
}

#[tokio::test]
async fn paid_admission_reserves_capacity_before_adding_work() {
    use super::decision::{PaidCommand, PaidFacts, PaidRefusal, VerifiedObservations, decide_paid};
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), Side::B).await;
    let mut full = store.state().clone();
    let id = fx::accept(&mut [&mut store]).await;
    fx::advance(&mut store, fx::deadlines().terminal.get() + 1).await;
    let terminal = store.state().terminal_by_id(id).unwrap();
    // 48 MiB / 12 KiB per duty. Only cardinality matters to this check.
    for i in 0..4096_u64 {
        full.book.terminals.insert(
            hellas_auth::Digest::hash(&i.to_be_bytes()),
            terminal.clone(),
        );
    }
    full.check_storage_capacity(true).unwrap();
    assert!(matches!(
        decide_paid(
            &PaidFacts::Channel(&full),
            PaidCommand::ApplyChannel(Box::new(proposal())),
            &VerifiedObservations::none()
        ),
        Err(PaidRefusal::Capacity { .. })
    ));
}

#[tokio::test]
async fn equivocation_pruned_loss_and_agreed_consent_survive_reopen() {
    use crate::model::work::{encode_transcript, result_digest, signing_hash};
    use hellas_kernel::SignedWorkResult;
    let ready = fx::ready();
    let input = fx::bundle(fx::NONCE);
    let buyer = tempfile::tempdir().unwrap();
    let seller = tempfile::tempdir().unwrap();
    let mut payer = open(buyer.path(), Side::A).await;
    let mut payee = open(seller.path(), Side::B).await;
    let id = fx::accept(&mut [&mut payer, &mut payee]).await;
    fx::commit(&mut payee, ChannelRecord::JobRunning { work_id: id }).await;
    for answer in [41, 42] {
        let events = fx::transcript_for(&input.request, &[answer]);
        let result = crate::job::paid_terminal_result(
            ready.channel(),
            &fx::authorization(),
            ready.invocation_policy(),
            &input,
            &events,
        )
        .unwrap();
        let signature = fx::provider().sign(signing_hash(result_digest(ready.channel(), &result)));
        fx::commit(
            &mut payer,
            ChannelRecord::ResultWitnessed {
                signed: SignedWorkResult { result, signature },
            },
        )
        .await;
        if answer == 41 {
            fx::commit(
                &mut payee,
                ChannelRecord::JobResult {
                    work_id: id,
                    result,
                    provider_signature: signature,
                    transcript: encode_transcript(&events).unwrap().into(),
                    retained_tree: None,
                },
            )
            .await;
            fx::commit(&mut payee, ChannelRecord::PlaintextReleased { work_id: id }).await;
        }
    }
    let evidence = *payer.state().violation(Side::B).unwrap();
    let payment = fx::deadlines().payment.get();
    fx::advance(&mut payee, payment).await;
    fx::advance(&mut payee, payment + 1).await;
    assert_eq!(payee.state().terminals().len(), 0);
    let consent = crate::work_close::prepare_agreed(&mut payee, &fx::provider(), None)
        .await
        .unwrap();
    close(&mut payer).await;
    close(&mut payee).await;
    let payer = open(buyer.path(), Side::A).await;
    let payee = open(seller.path(), Side::B).await;
    assert_eq!(payer.state().violation(Side::B), Some(&evidence));
    assert_eq!(payee.state().ledger(Side::A).released_unpaid(), fx::PRICE);
    assert_eq!(payee.state().agreed_consent(), Some(&consent));
}

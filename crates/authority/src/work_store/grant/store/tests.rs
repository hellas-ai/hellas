use super::*;
use crate::model::grant::budget::Usage;
use crate::test_support::{accept, dispatch, finish, ids, network, principal, proposal, setup};
use crate::work_store::grant::db::ADMISSION_LIMIT;
use crate::work_store::grant::tests::work_node;
use hellas_auth::assert_err;
use hellas_auth::authority::AuthenticatedCaller;
use hellas_channel::test_support::actors::FRIEND;
use hellas_private::StoreLocation;

// Reopen without changing the authority or enrollment.
async fn open_at(location: &StoreLocation, now: u64) -> NodeStore {
    NodeStore::open(location, network(), None, UnixMillis(now))
        .await
        .unwrap()
}

impl NodeStore {
    // Deadlines follow the simulated clock, including across calendar windows.
    async fn accept_at(
        &mut self,
        caller: &AuthenticatedCaller,
        nonce: u64,
        now: u64,
    ) -> Result<(ChannelId, Digest), NodeStoreError> {
        let (mut a, _, input) = proposal(self, nonce);
        a.acceptance_deadline_ms = UnixMillis(now + 1_000);
        a.terminal_deadline_ms = UnixMillis(now + 3_000);
        a.delivery_deadline_ms = UnixMillis(now + 4_000);
        let work = grant_work_id(self.state().network(), &a);
        let signature = principal(1).1.sign_digest(work).unwrap();
        accept(self, caller, (a, signature, &input), now).await?;
        Ok((a.channel_id, work))
    }

    async fn fill_to_reserve(&mut self) -> u64 {
        // Exclude setup writes from the measured WAL growth.
        let db = &mut self.db.inner;
        db.truncate().await.unwrap();
        let fill = ADMISSION_LIMIT - db.bytes().unwrap();
        sqlx::query_file!(
            "queries/provider_test_fill.sql",
            i64::try_from(fill).unwrap()
        )
        .execute(db.connection().unwrap())
        .await
        .unwrap();
        db.truncate().await.unwrap();
        let bytes = db.bytes().unwrap();
        assert!((48 * 1024 * 1024..49 * 1024 * 1024).contains(&bytes));
        bytes
    }

    pub(crate) async fn pause_next_statement(
        &mut self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        self.db.inner.pause_next_statement().await
    }

    pub(crate) async fn resume_statements(&mut self, release: std::sync::mpsc::Sender<()>) {
        self.db.inner.resume_statements(release).await;
    }

    pub(crate) fn commit_count(&self) -> u64 {
        self.db.revision
    }

    pub(crate) async fn assert_persisted(&mut self) -> Result<(), NodeStoreError> {
        self.db.assert_persisted(&self.state).await
    }

    /// Makes every later commit fail inside the database.
    pub(crate) async fn refuse_writes(&mut self) {
        self.db.inner.refuse("UPDATE", "provider_meta").await;
    }
}

#[tokio::test]
async fn redundant_acceptance_advances_replay_clock_and_rejects_rollback() {
    let directory = tempfile::tempdir().unwrap();
    let location = StoreLocation::for_test(directory.path());
    let mut node = work_node(directory.path())
        .with_now(UnixMillis(10))
        .build()
        .await;
    let proposal = node.proposal(FRIEND, ids::ALLOWANCE, 1);
    let provider_signature = node
        .accept(FRIEND, ids::FRIEND_GRANT, &proposal)
        .await
        .unwrap();
    let before = node.store.commit_count();
    let client = crate::model::grant::ChannelClient::of(&node.caller(FRIEND)).unwrap();
    assert_eq!(
        node.store
            .precheck_acceptance(
                &proposal.authorization,
                client,
                &proposal.signature,
                UnixMillis(30)
            )
            .await
            .unwrap(),
        Some(provider_signature),
    );
    assert_eq!(node.store.commit_count(), before);
    assert_eq!(node.store.state().now(), UnixMillis(10));

    // Duplicate authentication is read-only. A separately committed clock
    // floor must survive restart even though the acceptance did not change.
    node.store.tick(UnixMillis(30)).await.unwrap();
    node.store.close().await;
    let mut restored = NodeStore::open_initialized(&location, network())
        .await
        .unwrap();
    let mut expected = node.store.state().clone();
    expected.ledger.advance(30);
    assert_eq!(restored.state(), &expected);
    assert_eq!(restored.state().now(), UnixMillis(30));
    sqlx::query_file!("queries/provider_test_clock.sql")
        .execute(restored.db.inner.connection().unwrap())
        .await
        .unwrap();
    restored.close().await;
    assert_err!(
        NodeStore::open_initialized(&location, network()).await,
        NodeStoreError::Malformed
    );
}

#[tokio::test]
async fn authenticated_revision_refusal_persists_time_before_terms() {
    use crate::model::grant::ChannelClient;
    let directory = tempfile::tempdir().unwrap();
    let mut node = work_node(directory.path())
        .with_now(UnixMillis(10))
        .build()
        .await;
    let client = ChannelClient::of(&node.caller(FRIEND)).unwrap();
    let mut stale = node.proposal(FRIEND, ids::ALLOWANCE, 1);
    stale.authorization.grant_revision = Revision(2);
    let before = node.store.commit_count();
    assert_err!(
        node.store
            .precheck_acceptance(
                &stale.authorization,
                client,
                &stale.signature,
                UnixMillis(30)
            )
            .await,
        NodeStoreError::Grant(GrantError::Signature)
    );
    assert_eq!(node.store.commit_count(), before);
    let signature = FRIEND.node_key().sign_digest(stale.work()).unwrap();
    assert_err!(
        node.store
            .precheck_acceptance(&stale.authorization, client, &signature, UnixMillis(30))
            .await,
        NodeStoreError::Grant(GrantError::Revision(Revision(1)))
    );
    let mut valid = node.proposal(FRIEND, ids::ALLOWANCE, 2);
    valid.authorization.acceptance_deadline_ms = UnixMillis(20);
    let signature = FRIEND.node_key().sign_digest(valid.work()).unwrap();
    node.store.close().await;
    let location = StoreLocation::for_test(directory.path());
    let mut reopened = open_at(&location, 15).await;
    assert_eq!(reopened.state().now(), UnixMillis(30));
    assert_eq!(reopened.commit_count(), before + 1);
    assert_err!(
        reopened
            .precheck_acceptance(&valid.authorization, client, &signature, UnixMillis(15))
            .await,
        NodeStoreError::Grant(GrantError::Expired)
    );
    assert_eq!(reopened.commit_count(), before + 1);
}

#[tokio::test]
async fn a_poisoned_writer_refuses_new_acceptance_until_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let (mut store, caller) = setup(directory.path()).await;
    let before = store.state().clone();
    store.refuse_writes().await;
    let (first, signature, input) = proposal(&store, 1);
    assert_err!(
        accept(&mut store, &caller, (first, signature, &input), 1000).await,
        NodeStoreError::Storage(hellas_channel::work_store::StorageError::Sqlx(_))
    );
    let (next, signature, input) = proposal(&store, 2);
    assert_err!(
        accept(&mut store, &caller, (next, signature, &input), 1000).await,
        NodeStoreError::Storage(hellas_channel::work_store::StorageError::Poisoned)
    );
    assert_eq!(store.state(), &before);
    drop(store);
    let location = StoreLocation::for_test(directory.path());
    let mut store = open_at(&location, 1000).await;
    assert_eq!(store.state(), &before);
    accept(&mut store, &caller, (next, signature, &input), 1000)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_reader_rejects_a_corrupt_database_format_tag() {
    let directory = tempfile::tempdir().unwrap();
    let (mut store, _) = setup(directory.path()).await;
    sqlx::query_file!("queries/provider_test_format.sql")
        .execute(store.db.inner.connection().unwrap())
        .await
        .unwrap();
    store.close().await;
    let location = StoreLocation::for_test(directory.path());
    assert_err!(
        NodeStore::open_initialized(&location, network()).await,
        NodeStoreError::Malformed
    );
}

/// Compare every committed row with the pure decision after random mutations,
/// including revisions, pruned terminals and repeated cold opens.
#[tokio::test]
async fn every_commit_reopens_as_the_live_state() {
    let directory = tempfile::tempdir().unwrap();
    let (mut store, caller) = setup(directory.path()).await;
    // Lift the fixture's quotas; concurrency stays bounded.
    let leaf = store.state().grant(GrantId([1; 16])).unwrap().budget;
    for node in [BudgetNode::Machine, leaf] {
        let mut budget = ledger::definition(store.state().ledger(), node).unwrap();
        budget.revision = budget.revision.next().unwrap();
        budget.limits.clear();
        budget.max_in_flight = std::num::NonZeroU16::new(8).unwrap();
        store
            .commit(UnixMillis(1000), Change::Budget(budget), true)
            .await
            .unwrap();
    }
    let (mut seed, mut now) = (0x9e37_79b9_7f4a_7c15_u64, 1000);
    let mut next = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    // (channel, work, dispatched)
    let mut open: Vec<(ChannelId, Digest, bool)> = Vec::new();
    for nonce in 1..=400 {
        let step = next(8);
        match step {
            0 | 1 => match store.accept_at(&caller, nonce, now).await {
                Ok((channel, work)) => open.push((channel, work, false)),
                Err(NodeStoreError::Refused(_)) => {}
                Err(error) => panic!("{error:?}"),
            },
            2 | 3 if !open.is_empty() => {
                let index = next(open.len() as u64) as usize;
                let job = &mut open[index];
                if !job.2 {
                    dispatch(&mut store, &caller, (job.0, job.1), now)
                        .await
                        .unwrap();
                    job.2 = true;
                }
            }
            4 | 5 if !open.is_empty() => {
                let index = next(open.len() as u64) as usize;
                let (channel, work, dispatched) = open.remove(index);
                if !dispatched {
                    store.release(channel, work, UnixMillis(now)).await.unwrap();
                } else {
                    let (outcome, usage) = if next(2) == 0 {
                        let usage = Usage::Observed(Charge([1, 0, 2, 0, 0, 0, 0]));
                        (GrantOutcome::Failed, usage)
                    } else {
                        (GrantOutcome::Indeterminate, Usage::Unknown)
                    };
                    let job = (channel, work);
                    finish(&mut store, job, outcome, usage, false, now)
                        .await
                        .unwrap();
                }
            }
            6 => {
                now += next(400);
                store.tick(UnixMillis(now)).await.unwrap();
            }
            _ => {}
        }
        store.assert_persisted().await.unwrap();
        if step == 7 || next(16) == 0 {
            let live = store.state.clone();
            store.close().await;
            drop(store);
            store =
                NodeStore::open_initialized(&StoreLocation::for_test(directory.path()), network())
                    .await
                    .unwrap();
            assert_eq!(store.state, live);
        }
    }
}

/// Kill the store while an acceptance append is in flight and another job is
/// running. Recovery charges the running job once and releases both slots.
/// The interrupted acceptance either committed whole or left nothing.
#[tokio::test]
async fn a_store_killed_mid_append_recovers_every_hold_exactly_once() {
    let directory = tempfile::tempdir().unwrap();
    let (mut store, caller) = setup(directory.path()).await;
    let (channel, running) = store.accept_at(&caller, 1, 1000).await.unwrap();
    dispatch(&mut store, &caller, (channel, running), 1000)
        .await
        .unwrap();
    let reserved = store
        .state()
        .admission(channel, running)
        .unwrap()
        .reserved();
    let before = store.state().clone();
    let (b, signature, input) = proposal(&store, 2);
    let interrupted = grant_work_id(store.state().network(), &b);
    let (started, release) = store.pause_next_statement().await;
    {
        let mut accepting =
            std::pin::pin!(accept(&mut store, &caller, (b, signature, &input), 1000));
        tokio::select! {
            entered = started => entered.unwrap(),
            result = &mut accepting => panic!("append completed before the kill: {result:?}"),
        }
    }
    assert_eq!(
        store.state(),
        &before,
        "an unfinished append publishes nothing"
    );
    drop(release);
    drop(store);

    let location = StoreLocation::for_test(directory.path());
    let store = open_at(&location, 1001).await;
    let book = store.state().ledger();
    let machine = hellas_admission::Key::Machine;
    assert_eq!(book.holds().count(), 0);
    assert_eq!(
        book.node(machine)
            .unwrap()
            .counter(Meter::Requests, Window::Total)
            .used,
        reserved.get(Meter::Requests),
        "the running job is charged once at its reservation"
    );
    let channel = store.state().channel(channel).unwrap().job_book();
    assert_eq!(
        channel.terminal_by_id(running).unwrap().outcome.outcome,
        GrantOutcome::Indeterminate
    );
    assert!(channel.job_by_id(interrupted).is_none());
    assert!(
        channel
            .terminal_by_id(interrupted)
            .is_none_or(|t| t.outcome.outcome == GrantOutcome::Released)
    );
    let mut store = store;
    store.assert_persisted().await.unwrap();
    let recovered = store.state().clone();
    drop(store);
    let store = open_at(&location, 1001).await;
    assert_eq!(
        store.state(),
        &recovered,
        "reopening must not charge the interrupted job twice"
    );
}

#[tokio::test]
async fn revocations_use_the_reserve_even_with_a_pinned_wal() {
    use crate::test_support::{
        JOURNAL_AUTHORIZATION, execution_credential, passkey_caller, reopen, setup_with_credential,
        signed_caller,
    };
    use crate::work_store::grant::db::{Database, Owner};
    use hellas_auth::authority::{AdministrationCommand, CredentialCommand, GrantCommand};
    use sqlx::Connection;

    let dir = tempfile::tempdir().unwrap();
    let root = GrantId([0; 16]);
    let (mut store, secret) = setup_with_credential(dir.path()).await;
    let credential = execution_credential(&mut store, &secret, root).await;
    let before = store.state().now();
    let revision = store.commit_count();
    assert!(store.fill_to_reserve().await > ADMISSION_LIMIT);
    store.close().await;

    // No open jobs. Only the clock floor needs to advance on restart.
    let now = UnixMillis(before.0 + 1);
    let mut store = reopen(dir.path(), now.0).await.unwrap();
    assert_eq!(store.state().now(), now);
    assert_eq!(store.commit_count(), revision + 1);
    store.assert_persisted().await.unwrap();

    // A same-timestamp proposal tests admission independently of the tick.
    let caller = signed_caller(store.state().authority(), &credential, &principal(1).1, now);
    let (a, sig, input) = proposal(&store, 1);
    assert_err!(
        accept(&mut store, &caller, (a, sig, &input), now.0).await,
        NodeStoreError::Grant(GrantError::StateCapacity)
    );
    assert_err!(
        store.tick(UnixMillis(now.0 + 1)).await,
        NodeStoreError::Grant(GrantError::StateCapacity)
    );
    assert_eq!(store.commit_count(), revision + 1);
    assert_eq!(store.state().ledger().holds().count(), 0);

    let auth = store.state().authority();
    let admin = passkey_caller(auth, &secret, now);
    let expected = auth.grant(JOURNAL_AUTHORIZATION).unwrap().revision();
    let mut conn = Database::inspect(&StoreLocation::for_test(dir.path()), Owner::Provider)
        .await
        .unwrap();
    let mut reader = conn.begin().await.unwrap();
    sqlx::query_file!("queries/provider_meta.sql")
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    for command in [
        AdministrationCommand::Grant(GrantCommand::Revoke {
            authorization: root,
            id: JOURNAL_AUTHORIZATION,
            expected,
        }),
        AdministrationCommand::Credential(CredentialCommand::Revoke {
            authorization: root,
            id: credential.id(),
            expected: Revision(1),
        }),
    ] {
        tokio::select! {
            result = store.administer_authority(&admin, command, now) => result.unwrap(),
            () = commonware_runtime::Clock::sleep(&hellas_channel::test_support::context(), std::time::Duration::from_secs(3)) =>
                panic!("a pinned reader forced revocation to wait for the busy timeout"),
        };
    }
    reader.commit().await.unwrap();
    store.assert_persisted().await.unwrap();
    store.close().await;

    // A backwards wall clock must neither regress the floor nor spend another
    // revision. Both revocations must survive the reopen.
    let store = reopen(dir.path(), before.0).await.unwrap();
    assert_eq!(store.state().now(), now);
    assert_eq!(store.commit_count(), revision + 3);
    let auth = store.state().authority();
    assert!(auth.grant(JOURNAL_AUTHORIZATION).unwrap().revoked());
    assert!(auth.credential(credential.id()).unwrap().revoked());
}

#[tokio::test]
async fn a_full_disk_cannot_publish_partial_grant_changes() {
    use hellas_channel::work_store::{StorageError, StorageOutcome};

    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = setup(dir.path()).await;
    let before = store.state().clone();
    let old_revision = store.commit_count();
    #[expect(
        clippy::disallowed_methods,
        reason = "test-only page ceiling on the live grant writer"
    )]
    sqlx::raw_sql("PRAGMA max_page_count=1")
        .execute(store.db.inner.connection().unwrap())
        .await
        .unwrap();
    // Growing the configuration needs overflow pages after the revision CAS.
    let change = Change::Configure {
        expected: before.configuration().map_or(Revision(0), |c| c.revision),
        document: "x".repeat(256 * 1024),
        secrets: Default::default(),
    };
    let error = store.commit(before.now(), change, true).await.unwrap_err();
    assert_eq!(error.storage_outcome(), Some(StorageOutcome::Uncertain));
    assert!(
        matches!(error, NodeStoreError::Storage(StorageError::Sqlx(sqlx::Error::Database(e))) if e.code().as_deref()==Some("13"))
    );
    assert_err!(
        store.check_authority(),
        NodeStoreError::Storage(StorageError::Poisoned)
    );
    assert_eq!(store.state(), &before);
    store.close().await;
    let reopened = NodeStore::open_initialized(&StoreLocation::for_test(dir.path()), network())
        .await
        .unwrap();
    assert_eq!(reopened.state(), &before);
    assert_eq!(reopened.commit_count(), old_revision);
}

/// Cross the admission threshold with a real SQLite file, then settle every
/// outstanding job on a maximum-depth budget path across a day boundary.
#[tokio::test]
async fn full_provider_store_can_dispatch_and_settle_all_reserved_jobs() {
    use crate::model::grant::budget::{BudgetDef, MAX_BUDGET_PATH_LEN};
    use crate::test_support::{common_node, definition, execution_caller};
    use std::num::NonZeroU16;

    let directory = tempfile::tempdir().unwrap();
    let now = UnixMillis(24 * 86_400_000 - 1);
    let (mut store, secret) = common_node::bootstrap_node_with_credential(
        directory.path(),
        network(),
        Some(hellas_channel::test_support::software_enrollment(
            2, [2; 32],
        )),
        now,
    )
    .await
    .unwrap();
    let grant = definition(GrantId([1; 16]), principal(1).0);
    let capacity = ledger::MAX_CONCURRENT;
    assert_eq!(capacity, 256);
    let mut changes = vec![Change::Budget(BudgetDef {
        node: BudgetNode::Machine,
        parent: None,
        revision: Revision(1),
        limits: vec![],
        max_in_flight: NonZeroU16::new(capacity).unwrap(),
    })];
    let [account, pool, mut subject] =
        common_node::budgets(common_node::POOL, principal(1).0, vec![], capacity);
    changes.extend([Change::Budget(account), Change::Budget(pool)]);
    for n in (1..=8).rev() {
        subject.node = BudgetNode::Subject {
            pool: common_node::POOL,
            subject: principal(n).0,
        };
        changes.push(Change::Budget(subject.clone()));
        subject.parent = Some(subject.node);
    }
    let leaf = grant.budget;
    changes.extend([
        Change::Resource(grant.policies[0].clone()),
        Change::Define(grant),
    ]);
    store.commit_changes(now, changes, true).await.unwrap();
    let path = ledger::path(store.state().ledger(), leaf).unwrap();
    assert_eq!(path.len(), MAX_BUDGET_PATH_LEN);
    let caller = execution_caller(&mut store, &secret, GrantId([0; 16])).await;
    let mut jobs = Vec::new();
    for nonce in 1..=u64::from(capacity) {
        jobs.push(store.accept_at(&caller, nonce, now.0).await.unwrap());
    }
    assert_eq!(store.state().ledger().holds().count(), MAX_OPEN_JOBS);
    let initial = store.fill_to_reserve().await;
    let revision = store.commit_count();
    assert_err!(
        store.tick(UnixMillis(now.0 + 1)).await,
        NodeStoreError::Grant(GrantError::StateCapacity)
    );
    assert_eq!(store.commit_count(), revision);
    store.assert_persisted().await.unwrap();

    let at = now.0 + 1;
    let mut peak = initial;
    for job in &jobs {
        dispatch(&mut store, &caller, *job, at).await.unwrap();
        peak = peak.max(store.db.inner.bytes().unwrap());
    }
    store.assert_persisted().await.unwrap();
    for job in jobs {
        let usage = Usage::Observed(Charge([1, u64::MAX, 8, 0, 0, 0, 0]));
        finish(&mut store, job, GrantOutcome::Failed, usage, false, at)
            .await
            .unwrap();
        peak = peak.max(store.db.inner.bytes().unwrap());
    }
    eprintln!("provider DB and WAL bytes before {initial}, peak {peak}");
    assert!(peak > initial && peak <= 64 * 1024 * 1024);
    assert_eq!(store.commit_count(), revision + 2 * u64::from(capacity));
    store.assert_persisted().await.unwrap();
    let book = store.state().ledger();
    assert_eq!(book.holds().count(), 0);
    for id in path {
        let node = book.node(id.key()).unwrap();
        for window in Window::CALENDAR {
            let requests = node.counter(Meter::Requests, window);
            assert_eq!(requests.window_id, window.id(at));
            assert_eq!(requests.used, u64::from(capacity));
            assert_eq!(node.counter(Meter::InputTokens, window).used, u64::MAX);
        }
    }

    // Expiry makes the terminal pages reusable. A fresh proposal can advance
    // the retained lane to a nonce outside SQLite's signed range.
    let later = now.0 + 5000;
    store.tick(UnixMillis(later)).await.unwrap();
    let (channel, _) = store.accept_at(&caller, u64::MAX, later).await.unwrap();
    store.assert_persisted().await.unwrap();
    assert_eq!(
        store
            .state()
            .channel(channel)
            .unwrap()
            .book
            .proposal_nonce_high_water(()),
        u64::MAX
    );
}

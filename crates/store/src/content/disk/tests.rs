use super::*;
use futures::{FutureExt, StreamExt};
use hellas_storage::{Storage, Transaction};
use metadata::Read as _;

mod conformance;

impl DiskStore {
    async fn refuse_pins(&self) {
        sqlx::query_file!("queries/test_reject_pin.sql")
            .execute(&mut *self.writer().await)
            .await
            .unwrap();
    }

    async fn allow_pins(&self) {
        sqlx::query_file!("queries/test_drop_pin.sql")
            .execute(&mut *self.writer().await)
            .await
            .unwrap();
    }

    fn db(&self) -> &Database {
        &self.core.disk.as_ref().unwrap().db.0
    }

    async fn writer(&self) -> tokio::sync::MappedMutexGuard<'_, sqlx::SqliteConnection> {
        self.db().writer().await.unwrap()
    }
}

fn pin(name: &str) -> PinTarget {
    PinTarget {
        name: PinName::new(name.into()).unwrap(),
        policy: PinPolicy::Public,
    }
}
fn at(name: &str) -> Path {
    Path::new(PinName::new(name.into()).unwrap(), String::new()).unwrap()
}
async fn open(root: &FsPath) -> DiskStore {
    let store = DiskStore::open(
        hellas_private::StoreLocation::for_test(std::path::Path::new(&root)),
        vec![],
        IndexMode::Resume,
        None,
        Reservations::ram(32 << 20),
        false,
    )
    .await
    .unwrap();
    store.finish_recovery().await.unwrap();
    store
}
async fn put(store: &DiskStore, name: &str, bytes: &[u8]) -> ContentRef {
    let object = ContentRef::for_bytes(bytes);
    let mut session = store
        .upload(&Scope::Owner, object, Some(pin(name)))
        .await
        .unwrap();
    session
        .declare(&hellas_xet::chunk(bytes), true)
        .await
        .unwrap();
    let mut offset = 0;
    for chunk in hellas_xet::chunk(bytes) {
        let end = offset + chunk.data_len as usize;
        session.accept_chunk(&bytes[offset..end]).await.unwrap();
        offset = end;
    }
    assert!(session.complete());
    object
}
#[tokio::test]
async fn failed_sqlite_commit_never_exposes_a_pin_to_an_existing_watch() {
    let root = tempfile::tempdir().unwrap();
    let store = open(root.path()).await;
    let object = put(&store, "base", b"bytes").await;
    let cursor = store
        .pins(&Scope::Owner, "", Cursor::default())
        .await
        .unwrap()
        .cursor;
    let mut watch = store
        .watch(&Scope::Owner, "new", cursor.clone())
        .await
        .unwrap();
    let persisted = async || {
        store
            .db()
            .read()
            .await
            .unwrap()
            .pins()
            .await
            .unwrap()
            .contains_key(&pin("new").name)
    };
    sqlx::query_file!("queries/test_keep_base_insert.sql")
        .execute(&mut *store.writer().await)
        .await
        .unwrap();
    sqlx::query_file!("queries/test_keep_base_update.sql")
        .execute(&mut *store.writer().await)
        .await
        .unwrap();
    sqlx::query_file!("queries/test_keep_base_delete.sql")
        .execute(&mut *store.writer().await)
        .await
        .unwrap();
    store.refuse_pins().await;
    let value = PinValue {
        target: Target::Object(object),
        policy: PinPolicy::Public,
        expires: None,
    };
    assert!(
        store
            .set_pin(&Scope::Owner, &pin("new").name, None, Some(value.clone()))
            .await
            .is_err()
    );
    assert!(
        store
            .stat(&Scope::Public, &at("new"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(watch.next().now_or_never().is_none());
    assert!(!persisted().await);
    store.allow_pins().await;
    store
        .set_pin(&Scope::Owner, &pin("new").name, None, Some(value))
        .await
        .unwrap();
    assert!(
        matches!(watch.next().await.unwrap().unwrap(),PinEvent::Set{name,..}if name.as_str()=="new")
    );
    assert!(persisted().await);
}
#[tokio::test]
async fn cancelling_the_caller_during_sqlite_wait_still_commits_before_watch_and_reopen() {
    let root = tempfile::tempdir().unwrap();
    let store = open(root.path()).await;
    let object = put(&store, "base", b"bytes").await;
    let cursor = store
        .pins(&Scope::Owner, "", Cursor::default())
        .await
        .unwrap()
        .cursor;
    let mut watch = store
        .watch(&Scope::Owner, "new", cursor.clone())
        .await
        .unwrap();
    let disk = store.core.disk.as_ref().unwrap().clone();
    // Keep the writer occupied while the effect updates its pending
    // state. Its returned watcher must remain behind the shared commit gate.
    let tx = disk.db.0.write().await.unwrap();
    let authority = Arc::new(tokio::sync::Mutex::new(()));
    let acquiring = authority.clone();
    let scope = Scope::Owner.bind(
        move || {
            let acquiring = acquiring.clone();
            async move {
                let writer = acquiring.lock_owned().await;
                Ok(move || {
                    let _held = &writer;
                    Ok(())
                })
            }
        },
        std::future::pending,
    );
    let applying = store.clone();
    let caller = tokio::spawn(async move {
        applying
            .set_pin(
                &scope,
                &pin("new").name,
                None,
                Some(PinValue {
                    target: Target::Object(object),
                    policy: PinPolicy::Public,
                    expires: None,
                }),
            )
            .await
    });
    while store.core.state.lock().unwrap().generation == cursor.generation {
        tokio::task::yield_now().await;
    }
    assert!(watch.next().now_or_never().is_none());
    assert!(authority.try_lock().is_err());
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    assert!(authority.try_lock().is_err());
    tx.rollback().await.unwrap();
    assert!(
        matches!(watch.next().await.unwrap().unwrap(),PinEvent::Set{name,..}if name.as_str()=="new")
    );
    assert!(
        store
            .stat(&Scope::Public, &at("new"))
            .await
            .unwrap()
            .is_some()
    );
    assert!(authority.try_lock().is_ok());
    drop(watch);
    store.close().await;
    drop(disk);
    drop(store);
    let store = open(root.path()).await;
    assert_eq!(
        store
            .stat(&Scope::Public, &at("new"))
            .await
            .unwrap()
            .unwrap()
            .target
            .object(),
        object
    );
}
fn recovery_job() -> JobId {
    JobId {
        channel: hellas_auth::Digest::from_bytes([11; 32]),
        id: hellas_auth::Digest::from_bytes([12; 32]),
    }
}

#[tokio::test]
async fn root_reconciliation_preserves_an_owner_policy_change_queued_before_publication() {
    let root = tempfile::tempdir().unwrap();
    let store = open(root.path()).await;
    let object = put(&store, "proposal", b"root").await;
    let old = store
        .pins(&Scope::Owner, "proposal", Cursor::default())
        .await
        .unwrap()
        .pins
        .remove(0)
        .1;
    let disk = store.core.disk.as_ref().unwrap();
    let tx = disk.db.0.write().await.unwrap();
    let generation = store.core.state.lock().unwrap().generation;
    let owner = store.clone();
    let update = tokio::spawn(async move {
        owner
            .set_pin(
                &Scope::Owner,
                &pin("proposal").name,
                Some(&old),
                Some(PinValue {
                    policy: PinPolicy::Owner,
                    ..old.clone()
                }),
            )
            .await
    });
    while store.core.state.lock().unwrap().generation == generation {
        tokio::task::yield_now().await;
    }
    let publishing = store.clone();
    // This stale candidate is what reconciliation prepared before the Owner CAS.
    let reconcile = tokio::spawn(async move {
        publishing
            .restore_root(
                recovery_job(),
                Target::Object(object),
                PinTarget {
                    policy: PinPolicy::Jobs,
                    ..pin("accepted")
                },
                Some(pin("proposal").name),
            )
            .await
    });
    tx.rollback().await.unwrap();
    update.await.unwrap().unwrap();
    reconcile.await.unwrap().unwrap();
    let pins = store
        .pins(&Scope::Owner, "", Cursor::default())
        .await
        .unwrap()
        .pins;
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].0, pin("accepted").name);
    assert_eq!(pins[0].1.policy, PinPolicy::Owner);
    assert!(
        store
            .stat(&Scope::Public, &at("accepted"))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn failed_root_reconciliation_stays_protected_and_retry_cleans_its_temporary_scope() {
    let root = tempfile::tempdir().unwrap();
    let store = open(root.path()).await;
    let object = put(&store, "cache", b"journal-authoritative root").await;
    let old = store
        .pins(&Scope::Owner, "cache", Cursor::default())
        .await
        .unwrap()
        .pins
        .remove(0)
        .1;
    store
        .set_pin(&Scope::Owner, &pin("cache").name, Some(&old), None)
        .await
        .unwrap();
    store.refuse_pins().await;
    assert!(
        store
            .restore_root(
                recovery_job(),
                Target::Object(object),
                pin("retained"),
                None
            )
            .await
            .is_err()
    );
    assert_eq!(store.collect(&Scope::Owner).await.unwrap().bytes, 0);
    assert!(matches!(
        store
            .open_work(recovery_job(), vec![object], object.bytes())
            .await,
        Err(Error::Denied)
    ));
    store.allow_pins().await;
    store
        .restore_root(
            recovery_job(),
            Target::Object(object),
            pin("retained"),
            None,
        )
        .await
        .unwrap();
    assert!(store.core.live_jobs().unwrap().is_empty());
    assert_eq!(store.collect(&Scope::Owner).await.unwrap().bytes, 0);
    store.close().await;
    drop(store);
    let store = open(root.path()).await;
    let mut read = store
        .read(&Scope::Public, &at("retained"), 0..object.bytes())
        .await
        .unwrap();
    assert_eq!(
        read.bytes.next().await.unwrap().unwrap().as_ref(),
        b"journal-authoritative root"
    );
}

#[tokio::test]
async fn acquired_pin_deletion_can_retry_after_sql_failure_even_when_work_has_ended() {
    for ephemeral in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path()).await;
        let object = ContentRef::for_bytes(b"weights");
        let (url, http, serving) = super::super::acquire::tests::https(b"weights");
        store.core.http = http;
        store
            .set_on_miss(Arc::new(MissPolicy {
                allow_list: BTreeMap::from([(
                    object.id(),
                    Allowed {
                        bytes: object.bytes(),
                        locator: Locator::Https(url),
                    },
                )]),
                hints: None,
            }))
            .unwrap();
        let (local, scope) = if ephemeral {
            let work = JobContent::new(&store, recovery_job(), vec![], 0)
                .await
                .unwrap();
            let scope = work.scope().clone();
            (LocalStore::Job(work), scope)
        } else {
            let scope = store.open_work(recovery_job(), vec![], 0).await.unwrap();
            (LocalStore::Disk(store.clone()), scope)
        };
        local.acquire_missing(&scope, vec![object]).await.unwrap();
        serving.join().unwrap();
        sqlx::query_file!("queries/test_reject_delete.sql")
            .execute(&mut *store.writer().await)
            .await
            .unwrap();
        let end = async {
            match &local {
                LocalStore::Job(work) => work.end().await,
                LocalStore::Disk(node) => node.end_work(&scope).await,
                _ => unreachable!(),
            }
        };
        assert!(end.await.is_err());
        assert_eq!(
            store
                .pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins
                .len(),
            1
        );
        sqlx::query_file!("queries/test_drop_delete.sql")
            .execute(&mut *store.writer().await)
            .await
            .unwrap();
        match &local {
            LocalStore::Job(work) => work.end().await.unwrap(),
            LocalStore::Disk(node) => node.end_work(&scope).await.unwrap(),
            _ => unreachable!(),
        };
        assert!(
            store
                .pins(&Scope::Owner, "work/", Cursor::default())
                .await
                .unwrap()
                .pins
                .is_empty()
        );
        assert_eq!(
            store.collect(&Scope::Owner).await.unwrap().bytes,
            object.bytes()
        );
        assert_eq!(store.stats().unwrap().outstanding, 0);
    }
}

#[tokio::test]
async fn work_owned_is_durable_before_the_first_scope_and_survives_all_pin_removal() {
    let root = tempfile::tempdir().unwrap();
    let store = open(root.path()).await;
    put(&store, "ordinary", b"ordinary owner content").await;
    store.close().await;
    drop(store);
    let store = DiskStore::open(
        hellas_private::StoreLocation::for_test(root.path()),
        vec![],
        IndexMode::Resume,
        None,
        Reservations::ram(32 << 20),
        true,
    )
    .await
    .unwrap();
    store.finish_recovery().await.unwrap();
    let scope = store
        .open_work(
            JobId {
                channel: Digest::hash(b"channel"),
                id: Digest::hash(b"work"),
            },
            vec![],
            0,
        )
        .await
        .unwrap();
    assert!(store.db().read().await.unwrap().work_owned().await.unwrap());
    store.end_work(&scope).await.unwrap();
    let page = store
        .pins(&Scope::Owner, "", Cursor::default())
        .await
        .unwrap();
    for (name, value) in page.pins {
        store
            .set_pin(&Scope::Owner, &name, Some(&value), None)
            .await
            .unwrap();
    }
    assert!(store.collect(&Scope::Owner).await.unwrap().bytes > 0);
    assert_eq!(store.stats().unwrap().used, 0);
    assert_eq!(store.stats().unwrap().outstanding, 0);
    store.close().await;
    drop(store);
    // Refusal must precede startup cleanup, even when an owner removed every
    // lifecycle pin and only the monotone database fact identifies ownership.
    let incomplete = root.path().join("staging/incomplete");
    fs::write(&incomplete, b"do not clean a work-owned upper").unwrap();
    let result = DiskStore::open(
        hellas_private::StoreLocation::for_test(root.path()),
        vec![],
        IndexMode::Resume,
        None,
        Reservations::ram(32 << 20),
        true,
    )
    .await;
    assert!(matches!(result, Err(Error::WorkOwned)));
    assert_eq!(
        fs::read(&incomplete).unwrap(),
        b"do not clean a work-owned upper"
    );
    let daemon = open(root.path()).await;
    daemon.claim_work().await.unwrap();
    assert!(
        daemon
            .db()
            .read()
            .await
            .unwrap()
            .work_owned()
            .await
            .unwrap()
    );
    daemon.close().await;
}

#[tokio::test]
async fn durability_modes_apply_real_sqlite_pragmas() {
    for (durability, expected) in [(Durability::default(), 1), (Durability::Power, 2)] {
        let root = tempfile::tempdir().unwrap();
        let store = DiskStore::open(
            hellas_private::StoreLocation::for_test(root.path()).with_durability(durability),
            vec![],
            IndexMode::Resume,
            None,
            Reservations::ram(32 << 20),
            false,
        )
        .await
        .unwrap();
        let mut db = store.writer().await;
        #[expect(clippy::disallowed_methods, reason = "read the connection PRAGMA")]
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&mut *db)
            .await
            .unwrap();
        #[expect(clippy::disallowed_methods, reason = "read the connection PRAGMA")]
        let synchronous: i64 = sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(&mut *db)
            .await
            .unwrap();
        #[expect(clippy::disallowed_methods, reason = "read the connection PRAGMA")]
        let busy: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
            .fetch_one(&mut *db)
            .await
            .unwrap();
        assert_eq!(mode, "wal");
        assert_eq!(synchronous, expected);
        assert_eq!(busy, SQLITE_BUSY_TIMEOUT.as_millis() as i64);
        #[cfg(target_os = "macos")]
        {
            #[expect(clippy::disallowed_methods, reason = "read the connection PRAGMA")]
            let fullfsync: i64 = sqlx::query_scalar("PRAGMA fullfsync")
                .fetch_one(&mut *db)
                .await
                .unwrap();
            assert_eq!(fullfsync, i64::from(durability == Durability::Power));
        }
        drop(db);
        store.close().await;
    }
}
#[tokio::test]
async fn content_ownership_probe() {
    let Some(root) = std::env::var_os("HELLAS_CONTENT_OWNERSHIP_PROBE") else {
        return;
    };
    let result = DiskStore::open(
        hellas_private::StoreLocation::for_test(std::path::Path::new(&root)),
        vec![],
        IndexMode::Resume,
        None,
        Reservations::ram(32 << 20),
        false,
    )
    .await;
    assert!(matches!(result, Err(Error::Locked)));
}
#[tokio::test]
async fn a_second_process_cannot_open_the_content_database() {
    let root = tempfile::tempdir().unwrap();
    let store = open(root.path()).await;
    let output = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "content::disk::tests::content_ownership_probe"])
        .env("HELLAS_CONTENT_OWNERSHIP_PROBE", root.path())
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    store.close().await;
}

#[tokio::test]
async fn corrupt_upper_is_removed_without_losing_pins_and_can_be_uploaded_again() {
    for repair in ["read", "startup", "rescan-grow", "rescan-shrink"] {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path()).await;
        let content = b"verified owned bytes";
        let object = put(&store, "kept", content).await;
        let path = root.path().join("objects").join(object.id().to_string());
        let mut reading = if repair == "read" {
            Some(
                store
                    .read(&Scope::Owner, &at("kept"), 0..object.bytes())
                    .await
                    .unwrap(),
            )
        } else {
            None
        };
        fs::write(
            &path,
            if repair == "rescan-shrink" {
                b"x".to_vec()
            } else {
                vec![0xff; content.len() * 2]
            },
        )
        .unwrap();
        match repair {
            "read" => {
                assert!(
                    reading
                        .as_mut()
                        .unwrap()
                        .bytes
                        .next()
                        .await
                        .unwrap()
                        .is_err()
                );
                drop(reading);
            }
            "startup" => {
                store.close().await;
                drop(store);
                store = open(root.path()).await;
            }
            _ => store.rescan(vec![], IndexMode::Resume).await.unwrap(),
        }
        assert!(!path.exists(), "{repair}");
        assert_eq!(store.stats().unwrap().used, 0, "{repair}");
        let pins = store
            .pins(&Scope::Owner, "", Cursor::default())
            .await
            .unwrap();
        assert_eq!(pins.pins.len(), 1, "{repair}");
        assert_eq!(pins.pins[0].1.target.object(), object, "{repair}");
        assert!(
            matches!(
                store.stat(&Scope::Owner, &at("kept")).await,
                Err(Error::Missing)
            ),
            "{repair}"
        );
        assert_eq!(put(&store, "kept", content).await, object);
        let mut read = store
            .read(&Scope::Owner, &at("kept"), 0..object.bytes())
            .await
            .unwrap();
        assert_eq!(
            read.bytes.next().await.unwrap().unwrap().as_ref(),
            content,
            "{repair}"
        );
        assert_eq!(store.stats().unwrap().used, object.bytes(), "{repair}");
        drop(read);
        store.close().await;
    }
}

#[tokio::test]
async fn an_unmanaged_content_database_is_refused_without_baselining() {
    let root = tempfile::tempdir().unwrap();
    let store = open(root.path()).await;
    sqlx::query_file!("queries/test_drop_migrations.sql")
        .execute(&mut *store.writer().await)
        .await
        .unwrap();
    store.close().await;
    let location = StoreLocation::for_test(root.path());
    for _ in 0..2 {
        assert!(matches!(
            sqlite::open(&location).await,
            Err(Error::Incompatible)
        ));
    }
}

use super::*;

fn purchase_row(node: &Node) -> operations::Row {
    operations::Row::purchase(
        node.chain().network(),
        node.principal().unwrap(),
        prov(8),
        OperationId::generate().unwrap(),
        &fetch_job(7, "responses"),
    )
}

async fn reserved(node: &Node) -> (operations::Row, operations::Operation) {
    let row = purchase_row(node);
    let catalog = Catalog::paid(node.chain(), true).await.unwrap().unwrap();
    assert!(catalog.reserve(&row).await.unwrap());
    let operation = catalog.own(&row).await.unwrap();
    (row, operation)
}

#[tokio::test]
async fn interrupted_catalog_reservation_and_report_are_uncertain() {
    use crate::paid_client::tests::CommitInterruption;

    let (_dir, node) = buyer().await;
    let mut row = purchase_row(&node);
    let catalog = Catalog::paid(node.chain(), true).await.unwrap().unwrap();
    CommitInterruption::Stop
        .check(catalog.pause_next_commit().await, async {
            catalog.reserve(&row).await?;
            Ok(())
        })
        .await;
    drop(catalog);
    let catalog = Catalog::paid(node.chain(), false).await.unwrap().unwrap();
    let mut operation = catalog.own(&row).await.unwrap();
    let handed = operations::Completion {
        output: vec![1; 32],
        transcript: vec![2],
        provider_key: sk1().public_key().to_string(),
        finished: 1,
        reported: 0,
        available: false,
    };
    row.work = Some(vec![3; 32]);
    operation
        .commit(row.clone(), operations::Change::Complete(&handed, None))
        .await
        .unwrap();
    CommitInterruption::OuterDeadline
        .check(operation.pause_next_commit().await, async {
            operation.report(&handed).await?;
            Ok(())
        })
        .await;
    drop(operation);
    let catalog = Catalog::paid(node.chain(), false).await.unwrap().unwrap();
    assert_eq!(catalog.completion(&row).await.unwrap().unwrap().reported, 1);

    // A grant's default selector inserts and reads back its choice together.
    let host = ts::Host::builder().build().await;
    let options = host.options(vec![]);
    let grant = &options.target.offer().grant;
    let job = fetch_job(0, "responses");
    let id = OperationId::generate().unwrap();
    let mut row = operations::Row::grant(&options, grant.policies[0].resource, id, &job).unwrap();
    row.selector = Some(operations::grant_selector(
        &grant.id.to_string(),
        &job.digest().to_string(),
    ));
    let grants = Catalog::grants(&options.journal_root, true)
        .await
        .unwrap()
        .unwrap();
    CommitInterruption::InnerDeadline
        .check(grants.pause_next_commit().await, async {
            grants.selected(&row).await?;
            Ok(())
        })
        .await;
    row.id = OperationId::generate().unwrap().to_bytes().into();
    assert_eq!(grants.selected(&row).await.unwrap(), id);
    host.world.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn wallet_reservation_binding_survives_interruption_and_rejects_substitution()
-> StdResult<(), PurchaseError> {
    use crate::paid_client::tests::CommitInterruption;
    for cut in [None].into_iter().chain(CommitInterruption::ALL.map(Some)) {
        let (_dir, node) = buyer().await;
        let (row, mut operation) = reserved(&node).await;
        let provider = row.provider().unwrap();
        let id = Some([1; 16]);
        if let Some(cut) = cut {
            cut.check(operation.pause_next_commit().await, async {
                operation.bind_funding(&row.network, provider, id).await?;
                Ok(())
            })
            .await;
        } else {
            assert!(operation.bind_funding(&row.network, provider, id).await?);
        }
        drop(operation);
        let catalog = Catalog::paid(node.chain(), false).await?.unwrap();
        let mut reopened = catalog.own(&row).await?;
        assert_eq!(reopened.row().funding().unwrap(), id);
        assert!(!reopened.bind_funding(&row.network, provider, id).await?);
        let changed = reopened
            .bind_funding(&row.network, provider, Some([2; 16]))
            .await;
        assert!(matches!(changed, Err(PurchaseError::Identity)));
        assert!(!reopened.bind_target(&row.network, provider).await?);
        assert_eq!(reopened.row().funding().unwrap(), id);
        assert_eq!(reopened.row().revision, 1);
    }
    Ok(())
}

#[tokio::test]
async fn shutdown_waits_for_a_reopened_purchase_handoff() {
    use hellas_channel::work_store::channel::purchase::{
        PurchaseDisposition, PurchaseTerminal, PurchaseTracking,
    };
    let (_dir, node) = buyer().await;
    let mut row = purchase_row(&node);
    let id = row.id().unwrap();
    row.bound = 1;
    row.channel = Some(vec![1; 32]);
    row.setup = Some(vec![2; 32]);
    row.nonce = Some(3_u64.to_be_bytes().into());
    row.request = Some(vec![4; 32]);
    let catalog = Catalog::paid(node.chain(), true).await.unwrap().unwrap();
    assert!(catalog.reserve(&row).await.unwrap());
    let tracking = PurchaseTracking::new(
        &node.chain().client_journals(&row.provider),
        hellas_auth::Digest::from_bytes([1; 32]),
        hellas_auth::Digest::from_bytes([4; 32]),
    );
    tracking.register().unwrap();
    tracking
        .publish(PurchaseTerminal {
            channel: [1; 32],
            request: [4; 32],
            work: [5; 32],
            nonce: 3,
            price: 7,
            disposition: PurchaseDisposition::NotAccepted,
        })
        .unwrap();
    let (hook, mut paused) = tokio::sync::mpsc::unbounded_channel();
    let mut resume = Box::pin(operations::PAUSE_REOPEN.scope(hook, node.resume(id)));
    let release = tokio::select! {
        _ = &mut resume => panic!("handoff did not commit"),
        release = async {
            let (started, release) = paused.recv().await.unwrap();
            started.await.unwrap();
            release
        } => release,
    };
    let mut stop = Box::pin(node.shutdown());
    assert!(futures::poll!(&mut stop).is_pending());
    release.send(()).unwrap();
    assert!(matches!(
        resume.await.map_err(Error::into_execution),
        Err(ExecutionError::Terminal)
    ));
    stop.await.unwrap();
    assert!(!tracking.registered().unwrap());
    let saved = catalog
        .row(&row.owner, &row.network, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.disposition, Some(0));
}

#[tokio::test]
async fn shutdown_interrupts_direct_selectors_waiting_on_catalog_locks() {
    let dir = tempfile::tempdir().unwrap();
    let node = friend_node(dir.path()).await;
    let job = fetch_job(0, "responses");
    let paid = paid(&node, prov(8), 7).await;
    let host = ts::Host::builder().build().await;
    let mut options = host.options(vec![]);
    options.journal_root = node.grant_journals(&FRIEND.principal()).unwrap();
    // The replay and purge paths must find a real purchase before opening its catalog.
    let id = node
        .select_paid(&paid, &job, PurchaseIntent::ContinueOrStart)
        .await
        .unwrap();
    let _paid_lock = held_lock(&node.chain().client(), "operations.sqlite");
    let _grant_lock = held_lock(&options.journal_root, "operations.sqlite");
    let grant = local_grant(&host, options);
    async fn waiting<T>(operation: impl Future<Output = Result<T>>) {
        let mut operation = std::pin::pin!(operation);
        assert!(futures::poll!(&mut operation).is_pending());
        assert!(matches!(operation.await, Err(Error::Unavailable(_))));
    }
    let blocked = async {
        // Poll every lock contender once before starting shutdown.
        let (.., stopped) = tokio::join!(biased;
            waiting(node.select_paid(&paid, &job, PurchaseIntent::ContinueOrStart)),
            waiting(node.select_grant(&grant, &job, None)),
            waiting(node.resume(id)),
            waiting(node.resume_with(id, job.clone())),
            waiting(node.purge_result(id)),
            node.shutdown(),
        );
        stopped.unwrap();
    };
    tokio::select! {
        () = node.context().sleep(Duration::from_secs(5)) => panic!("shutdown waited for a catalog lock"),
        () = blocked => {}
    }
    host.world.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn only_empty_or_interrupted_databases_can_become_catalogs() -> sqlx::Result<()> {
    use sqlx::{
        Connection as _, SqliteConnection, migrate::Migrate as _, sqlite::SqliteConnectOptions,
    };

    let (_dir, node) = buyer().await;
    let client = node.chain().client();
    let grants = node.grant_journals(&node.principal().unwrap()).unwrap();
    let files = [&client, &grants].map(|root| root.join("operations.sqlite"));
    for (i, path) in files.iter().enumerate() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        let mut db = SqliteConnection::connect_with(&options).await?;
        // ANALYZE creates only SQLite statistics tables.
        #[expect(clippy::disallowed_methods, reason = "statistics-only database")]
        sqlx::raw_sql("ANALYZE").execute(&mut db).await?;
        db.close().await?;
        let refusal = if i == 0 {
            Catalog::paid(node.chain(), true).await
        } else {
            Catalog::grants(&grants, true).await
        };
        assert!(matches!(refusal, Err(PurchaseError::Incompatible(actual)) if *path == actual));

        let mut db = SqliteConnection::connect_with(&options).await?;
        #[expect(
            clippy::disallowed_methods,
            reason = "verify refusal leaves only statistics"
        )]
        let names = sqlx::query_scalar::<_, String>("SELECT name FROM sqlite_schema")
            .fetch_all(&mut db)
            .await?;
        assert!(names.iter().any(|name| name == "sqlite_stat1"));
        assert!(names.iter().all(|name| name.starts_with("sqlite_stat")));
        db.close().await?;

        // Two valid crash points: after SQLx bookkeeping or after only page one.
        std::fs::File::create(path).unwrap();
        let options = options
            .pragma("page_size", "4096")
            .pragma("user_version", "0");
        let mut db = SqliteConnection::connect_with(&options).await?;
        // An empty file can still name the application that owns it.
        #[expect(clippy::disallowed_methods, reason = "claim an empty database")]
        let mut own = async |id| {
            let claim = format!("PRAGMA application_id = {id}");
            sqlx::raw_sql(sqlx::AssertSqlSafe(claim))
                .execute(&mut db)
                .await
                .unwrap();
        };
        own(7).await;
        assert!(matches!(
            Catalog::grants([&client, &grants][i], true).await,
            Err(PurchaseError::Incompatible(_))
        ));
        own(0).await;
        if i == 0 {
            db.ensure_migrations_table(&sqlx::migrate!().table_name)
                .await?;
            // SQLx bookkeeping is recoverable only when it is the sole object.
            #[expect(
                clippy::disallowed_methods,
                reason = "exercise a foreign schema object"
            )]
            let mut execute =
                async |statement| sqlx::raw_sql(statement).execute(&mut db).await.unwrap();
            execute("CREATE VIEW unrelated AS SELECT 1").await;
            assert!(matches!(Catalog::paid(node.chain(), true).await,
                Err(PurchaseError::Incompatible(path)) if path == files[0]));
            execute("DROP VIEW unrelated").await;
        }
        db.close().await?;
    }
    assert_eq!(files[1].metadata().unwrap().len(), 4096);
    assert!(Catalog::paid(node.chain(), true).await.unwrap().is_some());
    assert!(Catalog::grants(&grants, true).await.unwrap().is_some());
    Ok(())
}

use super::*;

fn fetch() -> Job {
    Job::fetch(hellas_rpc::fetch::FetchTarget::Generic,
20, FetchContract::http().unwrap(), "http".into(), "request".into(),
        br#"{"url":"https://example.test/path","method":"GET","tls":{"roots":{"mode":"web_pki"}},"max_response_bytes":4096}"#.to_vec(),
        Assurance::ProducerSigned).unwrap()
}

fn http_policy(max_encoded_prepared_input: u32, max_upload_bytes: u64) -> InvocationPolicy {
    use hellas_rpc::protocol::invocation::{
        Admission, Limits,
        fetch::{FetchAdmission, FetchLimits, FetchRoutePolicy},
    };
    InvocationPolicy {
        admissions: vec![Admission::Fetch {
            admission: FetchAdmission {
                resource: None,
                contract: FetchContract::http().unwrap(),
                route: FetchRoutePolicy::open_fetch(false, vec![]),
                limits: FetchLimits {
                    max_request_body_bytes: 4096,
                    max_output_events: 64,
                    max_spool_bytes: 65536,
                    max_encoded_result_frame: 65536,
                    max_encoded_prepared_input,
                },
            },
        }],
        limits: Limits {
            max_upload_bytes,
            max_output_bytes: 65536,
            max_steps: 1,
            execution_timeout_ms: 60_000,
        },
    }
}

fn runner() -> PublicKey {
    ProducerSigningKey::from_secret_bytes([0x22; 32])
        .unwrap()
        .public_key()
}

#[tokio::test]
async fn folder_round_trip_preserves_semantics_and_exact_signed_input() {
    let directory = tempfile::tempdir().unwrap();
    let mut job = fetch();
    let default_folder = directory.path().join(job.folder_digest().to_string());
    job.save(&default_folder).await.unwrap();
    job.require_apple_app_id = Some(vec!["TEAM123456.app".parse().unwrap()]);
    job.require_apple_cdhash = Some(vec![[0xab; 32].into()]);
    assert!(job.save(&default_folder).await.is_err());
    let folder = directory.path().join(job.folder_digest().to_string());
    job.save(&folder).await.unwrap();
    let loaded = Job::load(&folder).await.unwrap();
    let default = Job::load(&default_folder).await.unwrap();
    assert!(default.require_apple_app_id.is_none() && default.require_apple_cdhash.is_none());
    assert_eq!(loaded.require_apple_app_id, job.require_apple_app_id);
    assert_eq!(loaded.require_apple_cdhash, job.require_apple_cdhash);
    assert_eq!(default.digest(), loaded.digest());
    assert_eq!(loaded.canonical_bytes(), job.canonical_bytes());
    assert_eq!(loaded.digest(), job.digest());
    let key = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
    let nonce = job.purchase_nonce(Digest::from_bytes([9; 32]), 1);
    let policy = http_policy(65536, 65536);
    let direct = job.prepare(&key, nonce, runner(), &policy).unwrap();
    let from_folder = loaded.prepare(&key, nonce, runner(), &policy).unwrap();
    assert_eq!(
        direct.canonical_bytes().unwrap(),
        from_folder.canonical_bytes().unwrap()
    );
    let hellas_rpc::protocol::invocation::Admission::Fetch { admission } = &policy.admissions[0]
    else {
        unreachable!()
    };
    let request = fetch::validate_input(
        &from_folder,
        admission,
        policy.limits.max_output_bytes,
        &key.public_key(),
    )
    .unwrap();
    assert_eq!(request.input.retention, hellas_rpc::Retention::Ephemeral);
    assert_eq!(request.input.service, "http");
    assert_eq!(request.input.caller_key, key.public_key());
    assert_ne!(nonce, loaded.purchase_nonce(Digest::from_bytes([9; 32]), 2));
    assert_ne!(
        direct.canonical_bytes().unwrap(),
        loaded
            .prepare(
                &key,
                loaded.purchase_nonce(Digest::from_bytes([9; 32]), 2),
                runner(),
                &policy,
            )
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        "a new purchase changes the actual signed input"
    );
    assert_ne!(nonce, loaded.purchase_nonce(Digest::from_bytes([8; 32]), 1));
    job.save(&folder).await.unwrap();
}

#[tokio::test]
async fn malformed_job_documents_and_missing_files_are_refused() {
    for change in [
        ("hellas.job.v1", "hellas.job.v2"),
        ("[payment]", "[payment]\nunknown = 1"),
        ("[application]", "[application]\nunknown = 1"),
        ("[fetch]", "[fetch]\nunknown = 1"),
        ("price = 20", "price = -1"),
        ("request.json", "missing.json"),
        ("request.json", "../request.json"),
        ("request.json", "/request.json"),
        ("hellas/fetch-0.0.2", "foreign/fetch"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        fetch().save(directory.path()).await.unwrap();
        let path = directory.path().join("job.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains(change.0),
            "missing mutation target {} in {text}",
            change.0
        );
        std::fs::write(path, text.replace(change.0, change.1)).unwrap();
        assert!(
            Job::load(directory.path()).await.is_err(),
            "accepted mutation {change:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn folder_paths_cannot_follow_a_symlink_outside_or_inside_the_folder() {
    use std::os::unix::fs::symlink;
    let directory = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fetch().save(directory.path()).await.unwrap();
    let payload = std::fs::read(directory.path().join("request.json")).unwrap();
    std::fs::write(outside.path().join("request.json"), &payload).unwrap();
    std::fs::remove_file(directory.path().join("request.json")).unwrap();
    symlink(
        outside.path().join("request.json"),
        directory.path().join("request.json"),
    )
    .unwrap();
    assert!(Job::load(directory.path()).await.is_err());
    std::fs::remove_file(directory.path().join("request.json")).unwrap();
    symlink(outside.path(), directory.path().join("link")).unwrap();
    let path = directory.path().join("job.toml");
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("request.json", "link/request.json");
    std::fs::write(path, text).unwrap();
    assert!(Job::load(directory.path()).await.is_err());
}

#[tokio::test]
async fn compute_folder_round_trip_binds_environment_plan_and_price() {
    use hellas_channel::test_support::channel::{environment, plan, work_policy};
    let content = || hellas_channel::test_support::channel::program_content();
    let job = Job::compute(
        20,
        hellas_channel::test_support::channel::evaluator(),
        environment(),
        plan(),
        vec![],
        content().await,
    )
    .await
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    job.save(directory.path()).await.unwrap();
    let loaded = Job::load(directory.path()).await.unwrap();
    assert_eq!(job.canonical_bytes(), loaded.canonical_bytes());
    let key = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
    let prepared = loaded
        .prepare(&key, [7; 32], runner(), &work_policy())
        .unwrap();
    assert_eq!(prepared.request.nonce, [7; 32]);
    assert_eq!(prepared.request.assurance, Assurance::ProducerSigned);
    let attested = loaded
        .input()
        .prepare_for(
            &loaded.manifest(),
            &key,
            [7; 32],
            runner(),
            &work_policy(),
            true,
            Assurance::AppleAppAttest,
        )
        .unwrap();
    assert_eq!(attested.request.assurance, Assurance::AppleAppAttest);
    assert_ne!(
        prepared.request.commitment().unwrap(),
        attested.request.commitment().unwrap()
    );
    assert_eq!(prepared.input, attested.input);
    assert_eq!(
        prepared.manifest(),
        &environment()
            .manifest(&hellas_channel::test_support::channel::evaluator())
            .unwrap()
    );
    assert_eq!(prepared.request.runner_public_key, runner());
    assert_ne!(
        job.digest(),
        Job::compute(
            21,
            hellas_channel::test_support::channel::evaluator(),
            environment(),
            plan(),
            vec![],
            content().await
        )
        .await
        .unwrap()
        .digest()
    );
}

#[tokio::test]
async fn compute_folder_round_trip_preserves_assurance_and_apple_requirements() {
    use hellas_channel::test_support::channel::{
        environment, evaluator, plan, program_content, work_policy,
    };

    let basic = Job::compute(
        20,
        evaluator(),
        environment(),
        plan(),
        vec![],
        program_content().await,
    )
    .await
    .unwrap();
    let apps = Some(vec!["TEAM123456.app".parse().unwrap()]);
    let hashes = Some(vec![[0xab; 32].into()]);
    let attested = Assurance::AppleAppAttest;
    let with = |assurance, apps, hashes| {
        basic
            .clone()
            .with_requirements(assurance, apps, hashes)
            .unwrap()
    };
    let job = with(attested, apps.clone(), hashes.clone());
    assert_eq!(basic.folder_digest(), basic.digest());
    assert_ne!(
        basic.folder_digest(),
        with(attested, None, None).folder_digest()
    );

    let directory = tempfile::tempdir().unwrap();
    let folder = directory.path().join(job.folder_digest().to_string());
    job.save(&folder).await.unwrap();
    let loaded = Job::load(&folder).await.unwrap();
    assert_eq!(loaded.assurance(), attested);
    assert_eq!(loaded.require_apple_app_id, apps);
    assert_eq!(loaded.require_apple_cdhash, hashes);
    assert_eq!(loaded.folder_digest(), job.folder_digest());
    assert_eq!(loaded.digest(), basic.digest());
    assert_eq!(
        loaded.input().tracking_digest(),
        basic.input().tracking_digest()
    );
    let key = ProducerSigningKey::generate();
    let prepared = loaded
        .prepare(&key, [7; 32], runner(), &work_policy())
        .unwrap();
    assert_eq!(prepared.request.assurance, attested);
    loaded.save(&folder).await.unwrap();
    for other in [
        with(Assurance::ProducerSigned, apps.clone(), hashes.clone()),
        with(attested, None, hashes),
        with(attested, apps, None),
    ] {
        assert_eq!(other.canonical_bytes(), loaded.canonical_bytes());
        assert_ne!(other.folder_digest(), loaded.folder_digest());
        assert!(other.save(&folder).await.is_err());
    }

    // Dropping assurance must never downgrade the saved requirements.
    let path = folder.join("job.toml");
    let mut doc: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    doc["compute"]
        .as_table_mut()
        .unwrap()
        .remove("assurance")
        .unwrap();
    std::fs::write(path, toml::to_string(&doc).unwrap()).unwrap();
    assert!(Job::load(&folder).await.is_err());
}

#[tokio::test]
async fn saved_jobs_and_attempts_distinguish_compute_evaluators() {
    use hellas_channel::test_support::channel::{environment, plan, program_content};
    let job = async |evaluator: &str| {
        Job::compute(
            20,
            evaluator.into(),
            environment(),
            plan(),
            vec![],
            program_content().await,
        )
        .await
        .unwrap()
    };
    let hip = job("test/hip").await;
    let cuda = job("test/cuda").await;
    let folder = tempfile::tempdir().unwrap();
    hip.save(folder.path()).await.unwrap();
    assert!(cuda.save(folder.path()).await.is_err());
    let saved = Job::load(folder.path()).await.unwrap();
    assert_eq!(saved.digest(), hip.digest());
    assert_ne!(saved.digest(), cuda.digest());
    assert_ne!(
        saved.input().tracking_digest(),
        cuda.input().tracking_digest()
    );
}

#[tokio::test]
async fn compute_folder_preserves_provider_held_assets_without_uploading_them() {
    use compute::{Environment, NamedAsset};
    let content = MemoryStore::new(Reservations::ram(
        hellas_channel::content::DEFAULT_MAX_STAGING_BYTES,
    ));
    let source = hellas_channel::content::upload_object(&content, b"self-contained source")
        .await
        .unwrap();
    let local = hellas_channel::content::upload_object(&content, b"caller-owned asset")
        .await
        .unwrap();
    let external = hellas_rpc::ContentRef::for_bytes(b"provider-held weights");
    let environment = Environment {
        sources: vec![source],
        model: hellas_rpc::protocol::invocation::compute::Model::new(vec![
            NamedAsset {
                name: "local".into(),
                object: local,
            },
            NamedAsset {
                name: "external".into(),
                object: external,
            },
        ])
        .unwrap(),
    };
    hellas_channel::content::upload_object(&content, &environment.canonical_bytes().unwrap())
        .await
        .unwrap();
    let job = Job::compute(
        20,
        hellas_channel::test_support::channel::evaluator(),
        environment,
        hellas_channel::test_support::channel::plan(),
        vec![],
        (LocalStore::Memory(content), Scope::Owner),
    )
    .await
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    job.save(directory.path()).await.unwrap();
    let mut other_model = hellas_channel::test_support::channel::work_policy();
    other_model.admissions = vec![hellas_rpc::protocol::invocation::Admission::Compute(
        hellas_rpc::protocol::invocation::Match {
            model: Some(hellas_rpc::ContentId::hash(b"other model")),
            ..Default::default()
        },
    )];
    assert!(job.input().admits(&other_model, false).is_err());
    let loaded = Job::load(directory.path()).await.unwrap();
    assert_eq!(loaded.canonical_bytes(), job.canonical_bytes());
    assert_eq!(loaded.digest(), job.digest());
    let JobInput::Compute { content, .. } = loaded.input() else {
        panic!()
    };
    assert_eq!(
        hellas_channel::content::read(&content.0, &content.1, source, source.bytes())
            .await
            .unwrap()
            .as_ref(),
        b"self-contained source"
    );
    assert_eq!(
        hellas_channel::content::read(&content.0, &content.1, local, local.bytes())
            .await
            .unwrap()
            .as_ref(),
        b"caller-owned asset"
    );
    assert!(matches!(
        hellas_channel::content::read(&content.0, &content.1, external, external.bytes()).await,
        Err(hellas_store::content::Error::Missing)
    ));
}

#[tokio::test]
async fn compute_folder_requires_sources_and_rejects_invalid_available_assets() {
    use compute::{Environment, NamedAsset};
    let source = hellas_rpc::ContentRef::for_bytes(b"required source");
    for missing_source in [true, false] {
        let content = MemoryStore::new(Reservations::ram(
            hellas_channel::content::DEFAULT_MAX_STAGING_BYTES,
        ));
        if !missing_source {
            hellas_channel::content::upload_object(&content, b"required source")
                .await
                .unwrap();
        }
        let asset = hellas_channel::content::upload_object(&content, b"present asset")
            .await
            .unwrap();
        let environment = Environment {
            sources: vec![source],
            model: hellas_rpc::protocol::invocation::compute::Model::new(vec![NamedAsset {
                name: "weights".into(),
                object: hellas_rpc::ContentRef::new(
                    asset.id(),
                    asset.bytes() + u64::from(!missing_source),
                ),
            }])
            .unwrap(),
        };
        hellas_channel::content::upload_object(&content, &environment.canonical_bytes().unwrap())
            .await
            .unwrap();
        let job = Job::compute(
            20,
            hellas_channel::test_support::channel::evaluator(),
            environment,
            hellas_channel::test_support::channel::plan(),
            vec![],
            (LocalStore::Memory(content), Scope::Owner),
        )
        .await
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let error = job.save(directory.path()).await.unwrap_err();
        if missing_source {
            assert!(matches!(
                error,
                JobError::Content(hellas_store::content::Error::Missing)
            ));
        } else {
            assert!(matches!(
                error,
                JobError::Content(hellas_store::content::Error::Invalid(_))
            ));
        }
    }
}

#[tokio::test]
async fn large_compute_plan_folders_round_trip_with_bounded_documents() {
    let content = MemoryStore::new(Reservations::ram(
        hellas_channel::content::DEFAULT_MAX_STAGING_BYTES,
    ));
    let source = hellas_channel::content::upload_object(&content, b"complete program")
        .await
        .unwrap();
    let environment = compute::Environment {
        sources: vec![source],
        model: Default::default(),
    };
    hellas_channel::content::upload_object(&content, &environment.canonical_bytes().unwrap())
        .await
        .unwrap();
    let plan = compute::Plan {
        calls: vec![compute::Call {
            entry: "many-arguments".into(),
            args: (0..4096).map(compute::Arg::U64).collect(),
            bind: vec![],
        }],
        step: None,
        outputs: vec![],
    };
    let job = Job::compute(
        20,
        hellas_channel::test_support::channel::evaluator(),
        environment,
        plan,
        vec![],
        (LocalStore::Memory(content), Scope::Owner),
    )
    .await
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    job.save(directory.path()).await.unwrap();
    let path = directory.path().join("job.toml");
    assert!(std::fs::metadata(&path).unwrap().len() > 64 * 1024);
    assert_eq!(
        Job::load(directory.path()).await.unwrap().canonical_bytes(),
        job.canonical_bytes()
    );
    std::fs::write(path, vec![b' '; MAX_DOCUMENT_BYTES + 1]).unwrap();
    assert!(Job::load(directory.path()).await.is_err());
    let mut oversized = job.input().clone();
    let JobInput::Compute { plan, .. } = &mut oversized else {
        panic!()
    };
    plan.calls[0].args = vec![compute::Arg::U64(0); MAX_DOCUMENT_BYTES / 16];
    let oversized = Job::from_input(20, oversized).unwrap();
    let directory = tempfile::tempdir().unwrap();
    assert!(oversized.save(directory.path()).await.is_err());
    assert!(!directory.path().join("job.toml").exists());
}

#[cfg(unix)]
#[test]
fn directory_reads_stay_with_the_selected_inode_after_its_name_is_replaced() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("job");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("input"), b"selected").unwrap();
    let held = hellas_private::ReadDirectory::open(&root).unwrap();
    std::fs::rename(&root, parent.path().join("moved")).unwrap();
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("input"), b"replacement").unwrap();
    assert_eq!(held.read(Path::new("input"), 32).unwrap(), b"selected");
}

#[tokio::test]
async fn typed_job_price_must_round_trip_through_toml() {
    assert!(Job::from_input(u64::MAX, fetch().input().clone()).is_err());
    let job = Job::from_input(i64::MAX as u64, fetch().input().clone()).unwrap();
    let directory = tempfile::tempdir().unwrap();
    job.save(directory.path()).await.unwrap();
    assert_eq!(
        Job::load(directory.path()).await.unwrap().digest(),
        job.digest()
    );
}

#[tokio::test]
async fn grant_jobs_save_without_a_payment() {
    let source = fetch();
    let job = Job::from_input(0, source.input().clone()).unwrap();
    let root = tempfile::tempdir().unwrap();
    job.save(root.path()).await.unwrap();
    let loaded = Job::load(root.path()).await.unwrap();
    assert_eq!(loaded.price(), 0);
    assert_eq!(loaded.digest(), job.digest());
    assert_eq!(loaded.canonical_bytes(), job.canonical_bytes());
}

use super::*;
use crate::job::Job;
use crate::node::TargetSpec;
use crate::node::operations::Catalog;
use hellas_auth::authority::*;
use hellas_authority::authenticator::Authenticator as _;
use hellas_authority::model::grant::budget::BudgetNode;
use hellas_authority::test_support::{compute::Compute, credentials, ids};
use hellas_channel::test_support::actors::{FRIEND, PROVIDER, ROOT};
use hellas_store::content::{LocalStore, MemoryStore, Reservations, Scope};

#[tokio::test]
async fn a_home_contact_receives_access_and_executes_a_compute_job() {
    let directory = tempfile::tempdir().unwrap();
    let location = StoreLocation::for_test(directory.path());
    let chain = hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet);
    let home = Home::open(&location, &chain, hellas_channel::test_support::context()).unwrap();
    let principal = home.principal().unwrap();
    let holder = NodeKey::from_public_key(home.producer.public_key()).unwrap();
    let assertion = home
        .owner()
        .unwrap()
        .assert(ContactCard::digest(principal, "embedder"))
        .await
        .unwrap();
    let contact = crate::contact::Contact {
        card: ContactCard::new(principal, "embedder".into(), assertion).unwrap(),
        holder,
    };
    let contact = crate::contact::Contact::decode(&contact.encode().unwrap()).unwrap();
    let mut allowance = Compute.allowance(ids::ALLOWANCE, FRIEND);
    let mut revised = allowance.definition.policies[0].clone();
    allowance.definition.policies[0]
        .invocation_policy
        .limits
        .max_upload_bytes = 1;
    revised.revision.0 += 1;
    if let BudgetNode::Subject { subject, .. } = &mut allowance.definition.budget {
        *subject = contact.card.principal();
    }
    let host = crate::test_support::Host::builder()
        .with_allowance(allowance)
        .build()
        .await;
    let remote = host.remote().await;
    let node = host.world.service.node();
    let admin = host.world.administrator(ROOT).await;
    let authorization = GrantId([210; 16]);
    let scope = GrantSpec {
        authority: admin.authority(),
        subject: contact.card.principal(),
        permissions: [Permission {
            operation: OperationId::new(hellas_authority::grant_service::WORK_EXECUTE).unwrap(),
            resource: hellas_authority::grant_service::allowance_resource(
                admin.authority(),
                host.allowance.id,
            ),
        }]
        .into(),
        not_before: hellas_channel::test_support::now(),
        expires: UnixMillis(u64::MAX),
        delegation_depth: 0,
        issuance: None,
    };
    let [] = credentials::issue(
        credentials::Issuer::Node(&node),
        &admin,
        ids::ROOT_GRANT,
        Some(authorization),
        scope.clone(),
    )
    .await;
    let (_, credential) = credentials::issue_one(
        &node,
        &admin,
        ids::ROOT_GRANT,
        scope,
        CredentialHolder::Node(contact.holder),
    )
    .await
    .unwrap();
    let offer = hellas_authority::model::grant::records::SignedOffer::sign(
        host.options(remote.addresses()).target.offer().clone(),
        &PROVIDER.node_key(),
    )
    .unwrap();
    let file = directory.path().join("shared.access");
    hellas_client::grant::access_bundle::AccessBundle {
        offers: vec![offer],
        authority: admin.authority(),
        authorization,
        subject: principal,
        holder,
        credential,
        expires: UnixMillis(u64::MAX),
        label: None,
    }
    .save(&file)
    .unwrap();
    let target = home
        .node()
        .resolve(TargetSpec::Access {
            file,
            provider: None,
            assurance: Default::default(),
            apple_policy: Default::default(),
            resource: None,
        })
        .await
        .unwrap();
    let environment = hellas_channel::test_support::channel::environment();
    let content = LocalStore::Memory(MemoryStore::new(Reservations::ram(
        hellas_channel::content::DEFAULT_MAX_STAGING_BYTES,
    )));
    hellas_channel::content::upload_object(&content, &environment.canonical_bytes().unwrap())
        .await
        .unwrap();
    let job = Job::from_input(
        0,
        crate::job::JobInput::Compute {
            evaluator: hellas_channel::test_support::channel::evaluator(),
            environment,
            plan: hellas_channel::test_support::channel::plan(),
            inputs: vec![],
            content: (content, Scope::Owner).into(),
        },
    )
    .unwrap();
    assert!(job.input().admits(target.policy().unwrap(), false).is_err());
    host.revise_policy(revised).await;
    let crate::node::Target::Grant(grant) = &target else {
        panic!("a grant target")
    };
    let id = home.node().select_grant(grant, &job, None).await.unwrap();
    let run = async || {
        let mut operation = home.node().submit(id, target.clone(), job.clone()).await?;
        let completed = operation.result().await?;
        operation.report_delivered().await?;
        crate::node::Result::Ok(completed)
    };
    let first = run().await.unwrap();
    assert_eq!(first.output.artifacts[0].bytes.as_bytes(), &[0]);
    let replay = run().await.unwrap();
    assert_eq!(first.transcript, replay.transcript);
    assert_eq!(
        host.backend.calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    // Pins do not change the job's identity, but a software root cannot meet them.
    let mut pinned = job.clone();
    pinned.require_apple_cdhash = Some(vec![[0xab; 32].into()]);
    let strict = home.node().submit(id, target.clone(), pinned).await;
    let refused = strict.unwrap().result().await.err().unwrap().to_string();
    assert!(refused.contains("Secure Enclave"), "{refused}");
    // A grant names its own network, so only its owner decides who may read it.
    let node = home.node();
    assert_ne!(grant.offer().network, node.chain().network());
    assert!(node.operation(id).await.unwrap().unwrap().reported);
    let mut resumed = node.resume(id).await.unwrap();
    assert_eq!(resumed.result().await.unwrap().transcript, first.transcript);
    drop(resumed);
    // A restarted node has resolved no access that could show stronger evidence.
    let restarted = Home::open(&location, &chain, hellas_channel::test_support::context()).unwrap();
    let assurance = hellas_rpc::Assurance::AppleAppAttest;
    let strict = job.clone().with_requirements(assurance, None, None);
    let refused = restarted.node().resume_with(id, strict.unwrap()).await;
    assert!(matches!(
        refused
            .map(|_| ())
            .map_err(crate::node::Error::into_execution),
        Err(crate::execution::ExecutionError::InsufficientEvidence)
    ));
    drop(restarted.node().resume_with(id, job.clone()).await.unwrap());
    restarted.close().await;
    let catalog = Catalog::grants(&grant.options.journal_root, false);
    let catalog = catalog.await.unwrap().unwrap();
    let network = grant.offer().network;
    let mut foreign = catalog
        .row(principal.as_bytes(), network.as_str(), id)
        .await
        .unwrap()
        .unwrap();
    // Neither another generation nor another owner may hand this result over.
    let generation = foreign.generation.replace(9_u64.to_be_bytes().into());
    catalog.replace_for_test(&foreign).await;
    assert!(matches!(
        node.resume(id)
            .await
            .map(|_| ())
            .map_err(crate::node::Error::into_execution),
        Err(crate::execution::ExecutionError::Identity)
    ));
    foreign.generation = generation;
    catalog.forget_for_test(&foreign).await;
    foreign.owner = vec![0x5a; foreign.owner.len()];
    catalog.replace_for_test(&foreign).await;
    drop(catalog);
    assert!(node.operation(id).await.unwrap().is_none());
    assert!(matches!(
        node.resume(id).await,
        Err(crate::node::Error::Unknown(_))
    ));
    home.close().await;
    remote.shutdown().await;
    host.world.service.shutdown().await.unwrap();
    host.content.close().await;
    let reopened = Home::open(&location, &chain, hellas_channel::test_support::context()).unwrap();
    assert_eq!(reopened.principal().unwrap(), principal);
    assert_eq!(reopened.producer.public_key(), home.producer.public_key());
    assert_eq!(reopened.chain.client(), home.chain.client());
    reopened.close().await;
}

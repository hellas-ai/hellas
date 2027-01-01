use super::*;
use crate::model::grant::budget::Limit;
use crate::test_support::lease;
use crate::work_store::grant::tests::saved;
use hellas_auth::authority::{self as auth, AuthorityId, OperationId, Permission};
use hellas_auth::{
    assert_err,
    test_support::{
        actors::{AGENT, FRIEND, OPERATOR, ROOT},
        ids,
    },
};
use std::path::Path;

#[tokio::test]
async fn the_authority_clock_floor_survives_reopening_at_an_older_time() {
    let directory = tempfile::tempdir().unwrap();
    let (mut store, secret) = bootstrap(directory.path()).await;
    let mut scope = admin();
    scope.subject = OPERATOR.principal();
    let permission = Permission {
        operation: OperationId::new("work.execute").unwrap(),
        resource: auth::ResourceId(Digest::hash(b"expired model")),
    };
    scope.permissions = [permission.clone()].into();
    scope.expires = UnixMillis(5);
    scope.issuance = None;
    let mut later = scope.clone();
    later.subject = FRIEND.principal();
    later.expires = UnixMillis(10000);
    let command = auth::GrantCommand::Issue {
        authorization: ids::ROOT_GRANT,
        id: ids::OPERATOR_GRANT,
        spec: scope,
    };
    administer(&mut store, &secret, command, UnixMillis(2)).await;
    // A second authority mutation persists the floor beyond the grant's expiry.
    administer(
        &mut store,
        &secret,
        auth::GrantCommand::Issue {
            authorization: ids::ROOT_GRANT,
            id: ids::FRIEND_GRANT,
            spec: later,
        },
        UnixMillis(6),
    )
    .await;
    let before = store.state().clone();
    drop(store);
    let store = NodeStore::open(lease(directory.path()), network(), None, UnixMillis(1))
        .await
        .unwrap();
    assert_eq!(store.state(), &before);
    assert_eq!(store.state().authority().now(), UnixMillis(6));
    assert_err!(
        store.state().authority().authorize(
            OPERATOR.principal(),
            ids::OPERATOR_GRANT,
            &permission,
            UnixMillis(2)
        ),
        auth::AuthorityError::Expired
    );
}

fn network() -> NetworkId {
    NetworkId::new("node-fixture").unwrap()
}
fn admin() -> GrantSpec {
    crate::test_support::common_node::admin_spec(
        AuthorityId(Digest::hash(b"node-fixture")),
        ROOT.principal(),
        &[],
        (UnixMillis(1), UnixMillis(10_000)),
        (10_000, 8),
        &["work.execute"],
    )
}
async fn bootstrap(path: &Path) -> (NodeStore, CredentialSecret) {
    NodeStore::bootstrap(
        lease(path),
        network(),
        ids::ROOT_GRANT,
        crate::test_support::common_node::approval_for(
            auth::Ownership::Bootstrap {
                root: ids::ROOT_GRANT,
                target: None,
            },
            admin(),
            admin(),
        ),
        None,
        UnixMillis(1),
    )
    .await
    .unwrap()
}
fn execution_grant() -> auth::GrantCommand {
    let mut spec = admin();
    spec.subject = OPERATOR.principal();
    spec.permissions = [Permission {
        operation: OperationId::new("work.execute").unwrap(),
        resource: auth::ResourceId(Digest::hash(b"model")),
    }]
    .into();
    spec.issuance = None;
    auth::GrantCommand::Issue {
        authorization: ids::ROOT_GRANT,
        id: ids::OPERATOR_GRANT,
        spec,
    }
}
async fn administer(
    store: &mut NodeStore,
    secret: &CredentialSecret,
    command: auth::GrantCommand,
    now: UnixMillis,
) {
    let caller = crate::test_support::passkey_caller(store.state().authority(), secret, now);
    let command = auth::AdministrationCommand::Grant(command);
    store
        .administer_authority(&caller, command, now)
        .await
        .unwrap();
}
fn machine() -> crate::model::grant::budget::BudgetDef {
    crate::model::grant::budget::BudgetDef {
        node: crate::model::grant::budget::BudgetNode::Machine,
        parent: None,
        revision: Revision(1),
        limits: vec![Limit::new(Meter::Requests, Window::Total, 10)],
        max_in_flight: std::num::NonZeroU16::new(2).unwrap(),
    }
}

#[tokio::test]
async fn a_providerless_authority_survives_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let (store, secret) = bootstrap(directory.path()).await;
    let caller =
        crate::test_support::passkey_caller(store.state().authority(), &secret, UnixMillis(1));
    assert_eq!(store.state().authority().authority(), admin().authority);
    assert_err!(store.state().provider(), NodeStoreError::MissingProvider);
    drop(store);
    let reopened = NodeStore::open(lease(directory.path()), network(), None, UnixMillis(2))
        .await
        .unwrap();
    assert_eq!(reopened.state().authority().revision(), Revision(1));
    crate::test_support::passkey_caller(reopened.state().authority(), &secret, UnixMillis(2));
    reopened
        .state()
        .authority()
        .authorize_caller(
            &caller,
            ids::ROOT_GRANT,
            &Permission {
                operation: OperationId::new(auth::CREDENTIAL_ISSUE).unwrap(),
                resource: admin().authority.resource(),
            },
            UnixMillis(2),
        )
        .unwrap();
}

#[tokio::test]
async fn offline_recovery_replaces_the_credential_at_its_expected_revision() {
    let directory = tempfile::tempdir().unwrap();
    let mut replacement = admin();
    replacement.subject = FRIEND.principal();
    let recover = async |expected| {
        NodeStore::recover_offline(
            &lease(directory.path()),
            network(),
            expected,
            crate::test_support::common_node::approval_for(
                auth::Ownership::Recover { expected },
                replacement.clone(),
                replacement.clone(),
            ),
            UnixMillis(2),
        )
        .await
    };
    assert_err!(recover(Revision(1)).await, NodeStoreError::Uninitialized);
    let (store, original) = bootstrap(directory.path()).await;
    let before = store.state().clone();
    drop(store);
    assert_err!(
        recover(Revision(2)).await,
        NodeStoreError::Authority(auth::AuthorityError::Revision)
    );
    assert_eq!(saved(directory.path()).await, before);
    let (revision, replacement) = recover(Revision(1)).await.unwrap();
    assert_eq!(revision, Revision(2));
    let store = NodeStore::open(lease(directory.path()), network(), None, UnixMillis(3))
        .await
        .unwrap();
    let authority = store.state().authority();
    assert_eq!(
        (authority.revision(), authority.generation()),
        (revision, 2)
    );
    let root = authority.grant(ids::ROOT_GRANT).unwrap();
    assert_eq!(root.spec().subject, FRIEND.principal());
    let authenticate = |secret| {
        crate::test_support::try_passkey_caller(authority, secret, UnixMillis(3)).map(|_| ())
    };
    assert_eq!(
        authenticate(&original),
        Err(auth::AuthorityError::Credential)
    );
    assert_eq!(authenticate(&replacement), Ok(()));
    for path in hellas_channel::test_support::all_files(directory.path()) {
        let bytes = std::fs::read(path).unwrap();
        for secret in [&original, &replacement] {
            assert!(
                !bytes
                    .windows(32)
                    .any(|bytes| bytes == secret.expose_secret())
            );
        }
    }
}

#[tokio::test]
async fn service_and_mixed_administration_are_revoked_while_execution_and_accounting_survive() {
    let directory = tempfile::tempdir().unwrap();
    let mut initial = admin();
    initial
        .issuance
        .as_mut()
        .unwrap()
        .operations
        .insert(OperationId::new("host.reboot").unwrap());
    let (mut store, secret) = NodeStore::bootstrap(
        lease(directory.path()),
        network(),
        ids::ROOT_GRANT,
        crate::test_support::common_node::approval_for(
            auth::Ownership::Bootstrap {
                root: ids::ROOT_GRANT,
                target: None,
            },
            initial.clone(),
            initial,
        ),
        None,
        UnixMillis(1),
    )
    .await
    .unwrap();
    let mut mixed = admin();
    mixed.subject = FRIEND.principal();
    mixed.issuance = None;
    mixed.permissions = ["work.execute", "host.reboot"]
        .map(|op| Permission {
            operation: OperationId::new(op).unwrap(),
            resource: admin().authority.resource(),
        })
        .into();
    administer(&mut store, &secret, execution_grant(), UnixMillis(2)).await;
    administer(
        &mut store,
        &secret,
        auth::GrantCommand::Issue {
            authorization: ids::ROOT_GRANT,
            id: ids::FRIEND_GRANT,
            spec: mixed,
        },
        UnixMillis(2),
    )
    .await;
    store
        .configure_budget(machine(), UnixMillis(2))
        .await
        .unwrap();
    let before = store.state().clone();
    drop(store);
    let mut replacement = admin();
    replacement.subject = AGENT.principal();
    NodeStore::recover_offline(
        &lease(directory.path()),
        network(),
        before.authority().revision(),
        crate::test_support::common_node::approval_for(
            auth::Ownership::Recover {
                expected: before.authority().revision(),
            },
            replacement.clone(),
            replacement,
        ),
        UnixMillis(2),
    )
    .await
    .unwrap();
    let after = saved(directory.path()).await;
    assert_eq!(after.ledger(), before.ledger());
    assert_eq!(
        after.authority().grant(ids::OPERATOR_GRANT),
        before.authority().grant(ids::OPERATOR_GRANT)
    );
    let mixed = after.authority().grant(ids::FRIEND_GRANT).unwrap();
    assert!(mixed.revoked());
}

#[tokio::test]
async fn offline_inspection_recovers_the_revision_after_a_lost_recovery_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let database = HomeDatabase::at(&hellas_private::StoreLocation::for_test(directory.path()));
    let query = auth::InspectionQuery::Credentials { after: None };
    let inspect = || NodeStore::inspect_offline(&database, network(), &query);
    assert_err!(inspect().await, NodeStoreError::Uninitialized);
    let (store, _) = bootstrap(directory.path()).await;
    assert_eq!(
        inspect().await.unwrap().generation,
        1,
        "a running owner is no obstacle"
    );
    drop(store);
    for generation in [2, 3] {
        let before = inspect().await.unwrap();
        let expected = before.revision;
        // Lose both the committed receipt and its unpublished credential.
        drop(
            NodeStore::recover_offline(
                &lease(directory.path()),
                network(),
                expected,
                crate::test_support::common_node::approval_for(
                    auth::Ownership::Recover { expected },
                    admin(),
                    admin(),
                ),
                UnixMillis(generation),
            )
            .await
            .unwrap(),
        );
        let after = inspect().await.unwrap();
        assert_eq!(after.generation, generation);
        assert!(after.revision > expected);
    }
}

#[tokio::test]
async fn client_prepared_bootstrap_survives_a_lost_reply() {
    let directory = tempfile::tempdir().unwrap();
    let approval = crate::test_support::common_node::approval_for(
        auth::Ownership::Bootstrap {
            root: ids::ROOT_GRANT,
            target: None,
        },
        admin(),
        admin(),
    );
    let (request, secret) = approval.prepare(None).unwrap();
    drop(
        NodeStore::bootstrap_prepared(
            lease(directory.path()),
            network(),
            ids::ROOT_GRANT,
            request.clone(),
            None,
            UnixMillis(1),
        )
        .await
        .unwrap(),
    );
    assert_err!(
        NodeStore::bootstrap_prepared(
            lease(directory.path()),
            network(),
            ids::ROOT_GRANT,
            request,
            None,
            UnixMillis(2),
        )
        .await,
        NodeStoreError::AlreadyInitialized
    );
    let store = NodeStore::open(lease(directory.path()), network(), None, UnixMillis(2))
        .await
        .unwrap();
    crate::test_support::passkey_caller(store.state().authority(), &secret, UnixMillis(2));
}

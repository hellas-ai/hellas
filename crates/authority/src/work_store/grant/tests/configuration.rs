use super::*;
use crate::model::grant::configuration::{
    ConfigurationDocument, ConfigurationSecrets, ConfiguredBudget, NodeConfiguration,
};

fn budget(max_in_flight: u16, limits: Vec<Limit>) -> ConfiguredBudget {
    ConfiguredBudget {
        max_in_flight: std::num::NonZeroU16::new(max_in_flight).unwrap(),
        limits,
    }
}

fn configuration(machine: ConfiguredBudget, account: ConfiguredBudget) -> NodeConfiguration {
    let policy = policy();
    NodeConfiguration::new(
        Some(machine),
        [(policy.account, account)].into(),
        vec![policy],
    )
    .unwrap()
}

async fn store(path: &std::path::Path) -> NodeStore {
    let provider = hellas_channel::test_support::software_enrollment(2, [2; 32]);
    common_node::bootstrap_node(path, network(), Some(provider), UnixMillis(1000))
        .await
        .unwrap()
}

fn document(replaces: u64, text: &str) -> ConfigurationDocument {
    ConfigurationDocument {
        revision: Revision(replaces),
        document: text.into(),
        secrets: Default::default(),
    }
}

impl NodeStore {
    async fn apply_configuration(
        &mut self,
        configuration: &NodeConfiguration,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let expected = self
            .state()
            .configuration()
            .map_or(Revision(0), |c| c.revision);
        self.configure(document(expected.0, ""), configuration, now)
            .await
    }
}

#[tokio::test]
async fn the_configuration_builds_the_tree_once_and_replays() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = store(directory.path()).await;
    let requests = vec![Limit::new(Meter::Requests, Window::Total, 9)];
    let configured = configuration(budget(3, requests.clone()), budget(2, vec![]));
    store
        .apply_configuration(&configured, UnixMillis(1001))
        .await
        .unwrap();
    let account = BudgetNode::Account(policy().account);
    let state = store.state().clone();
    assert_eq!(
        state
            .machine_capacity()
            .unwrap()
            .unwrap()
            .max_in_flight
            .get(),
        3
    );
    assert_eq!(state.machine_capacity().unwrap().unwrap().limits, requests);
    let definition = ledger::definition(&state.ledger, account).unwrap();
    assert_eq!(
        (
            definition.parent,
            definition.revision,
            definition.max_in_flight.get()
        ),
        (Some(BudgetNode::Machine), Revision(1), 2)
    );
    assert_eq!(state.resource(policy().resource), Some(&policy()));

    // Reapplying a document advances its revision without revising its budgets.
    store
        .apply_configuration(&configured, UnixMillis(1002))
        .await
        .unwrap();
    assert_eq!(store.state().configuration().unwrap().revision, Revision(2));
    assert_eq!(
        store.state().machine_capacity().unwrap(),
        state.machine_capacity().unwrap()
    );
    assert_eq!(
        ledger::definition(&store.state().ledger, account),
        ledger::definition(&state.ledger, account)
    );

    // A changed account bumps only that node; the machine keeps its revision.
    let changed = configuration(budget(3, requests), budget(5, vec![]));
    store
        .apply_configuration(&changed, UnixMillis(1003))
        .await
        .unwrap();
    let definition = ledger::definition(&store.state().ledger, account).unwrap();
    assert_eq!(
        (definition.revision, definition.max_in_flight.get()),
        (Revision(2), 5)
    );
    assert_eq!(
        store.state().machine_capacity().unwrap().unwrap().revision,
        state.machine_capacity().unwrap().unwrap().revision
    );

    let owned = |state: &super::super::state::State| {
        (
            state.machine_capacity().unwrap(),
            ledger::definition(&state.ledger, account),
            state.resource(policy().resource).cloned(),
        )
    };
    let after = owned(store.state());
    drop(store);
    let reopened = NodeStore::open(lease(directory.path()), network(), None, UnixMillis(1004))
        .await
        .unwrap();
    assert_eq!(owned(reopened.state()), after);
}

#[tokio::test]
async fn machine_concurrency_is_bounded_by_open_jobs() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = store(directory.path()).await;
    let max = u16::try_from(super::super::store::MAX_OPEN_JOBS).unwrap();
    assert_err!(
        store
            .apply_configuration(
                &configuration(budget(max + 1, vec![]), budget(1, vec![])),
                UnixMillis(1001)
            )
            .await,
        NodeStoreError::Ledger(ledger::LedgerError::InvalidLimits)
    );
    assert!(store.state().machine_capacity().unwrap().is_none());
    store
        .apply_configuration(
            &configuration(budget(max, vec![]), budget(1, vec![])),
            UnixMillis(1002),
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .state()
            .machine_capacity()
            .unwrap()
            .unwrap()
            .max_in_flight
            .get(),
        max
    );
}

#[tokio::test]
async fn rejected_configuration_changes_nothing_in_memory_or_on_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = store(directory.path()).await;
    store
        .apply_configuration(
            &configuration(budget(3, vec![]), budget(2, vec![])),
            UnixMillis(1001),
        )
        .await
        .unwrap();
    let before = store.state().clone();
    let mut invalid_resource = policy();
    invalid_resource.account = ResourceId(hellas_auth::Digest::hash(b"another account"));
    let candidate = NodeConfiguration::new(
        Some(budget(9, vec![])),
        [(invalid_resource.account, budget(5, vec![]))].into(),
        vec![invalid_resource],
    )
    .unwrap();
    assert!(
        store
            .configure(document(1, "new document"), &candidate, UnixMillis(1002))
            .await
            .is_err()
    );
    assert_eq!(store.state(), &before);
    drop(store);
    let reopened = NodeStore::open(lease(directory.path()), network(), None, before.now())
        .await
        .unwrap();
    assert_eq!(reopened.state(), &before);
}

#[tokio::test]
async fn document_and_authority_share_one_commit() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = store(directory.path()).await;
    let secrets = ConfigurationSecrets(
        [(
            "backend".into(),
            [("key".into(), "private-api-key".into())].into(),
        )]
        .into(),
    );
    assert!(!format!("{secrets:?}").contains("private-api-key"));
    let configured = configuration(budget(3, vec![]), budget(2, vec![]));
    store
        .configure(
            ConfigurationDocument {
                secrets: secrets.clone(),
                ..document(0, "first")
            },
            &configured,
            UnixMillis(1001),
        )
        .await
        .unwrap();
    let mut changed_secrets = secrets.clone();
    changed_secrets
        .0
        .get_mut("backend")
        .unwrap()
        .insert("key".into(), "replacement".into());
    let changed = configuration(budget(9, vec![]), budget(5, vec![]));
    let before = store.state().clone();
    assert!(
        store
            .configure(
                ConfigurationDocument {
                    secrets: changed_secrets,
                    ..document(0, "stale")
                },
                &changed,
                UnixMillis(1002)
            )
            .await
            .is_err()
    );
    assert_eq!(store.state(), &before);
    store
        .configure(
            ConfigurationDocument {
                secrets: secrets.clone(),
                ..document(1, "second")
            },
            &changed,
            UnixMillis(1002),
        )
        .await
        .unwrap();
    let committed = store.state().clone();
    assert_eq!(committed.configuration().unwrap().document, "second");
    assert_eq!(committed.configuration().unwrap().secrets, secrets);
    assert_eq!(committed.configuration().unwrap().revision, Revision(2));
    assert_eq!(
        committed
            .machine_capacity()
            .unwrap()
            .unwrap()
            .max_in_flight
            .get(),
        9
    );
    drop(store);
    let reopened = NodeStore::open(lease(directory.path()), network(), None, committed.now())
        .await
        .unwrap();
    assert_eq!(reopened.state(), &committed);
}

#[tokio::test]
async fn withdrawing_resources_hides_the_catalogue_and_preserves_existing_ownership() {
    let directory = tempfile::tempdir().unwrap();
    let mut store = store(directory.path()).await;
    let configured = configuration(budget(3, vec![]), budget(2, vec![]));
    store
        .apply_configuration(&configured, UnixMillis(1001))
        .await
        .unwrap();
    store
        .apply_configuration(&NodeConfiguration::default(), UnixMillis(1002))
        .await
        .unwrap();
    assert_eq!(store.state().catalogue().count(), 0);
    assert_eq!(store.state().resource(policy().resource), Some(&policy()));
    drop(store);
    let mut reopened = NodeStore::open(lease(directory.path()), network(), None, UnixMillis(1003))
        .await
        .unwrap();
    assert_eq!(reopened.state().catalogue().count(), 0);
    reopened
        .apply_configuration(&configured, UnixMillis(1004))
        .await
        .unwrap();
    assert_eq!(
        reopened.state().catalogue().cloned().collect::<Vec<_>>(),
        vec![policy()]
    );
}

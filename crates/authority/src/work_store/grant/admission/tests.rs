use super::*;
use crate::model::grant::budget::{Meter, Window};
use crate::test_support::*;
use crate::work_store::grant::{
    NodeStore,
    db::{Database, Owner},
    state::Change,
    tests::work_node,
};
use hellas_channel::work_store::Applied;
use hellas_private::StoreLocation;
use hellas_rpc::protocol::value::canonical_dag_cbor;
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};

struct Accepted {
    _directory: tempfile::TempDir,
    node: TestNode,
    before: State,
    request: Proposal,
    provider_signature: hellas_auth::Signature,
}
impl Accepted {
    async fn new() -> Self {
        use {crate::test_support::ids, hellas_channel::test_support::actors::FRIEND};
        let directory = tempfile::tempdir().unwrap();
        let mut node = work_node(directory.path()).build().await;
        let before = node.snapshot();
        let request = node.proposal(FRIEND, ids::ALLOWANCE, 1);
        let provider_signature = node
            .accept(FRIEND, ids::FRIEND_GRANT, &request)
            .await
            .unwrap();
        Self {
            _directory: directory,
            node,
            before,
            request,
            provider_signature,
        }
    }
    fn record(&self) -> &AdmissionRecord {
        self.node
            .store
            .state()
            .admission(self.request.authorization.channel_id, self.request.work())
            .unwrap()
    }
    fn acceptance(&self, execution: ExecutionRecord) -> [Change; 1] {
        [Change::Accepted {
            authorization: self.request.authorization,
            client_signature: self.request.signature,
            provider_signature: self.provider_signature,
            charge: self.record().reserved,
            selection: self.record().selection,
            execution,
        }]
    }

    async fn stopped(&mut self) -> (StoreLocation, SqliteConnection) {
        self.node.store.close().await;
        let root = StoreLocation::for_test(self.node.path());
        let options = SqliteConnectOptions::new().filename(Database::path(&root, Owner::Provider));
        (
            root,
            SqliteConnection::connect_with(&options).await.unwrap(),
        )
    }
}

#[tokio::test]
async fn replay_requires_the_exact_authorized_lineage() {
    struct Tamper {
        name: &'static str,
        change: fn(&mut ExecutionRecord),
    }
    let mut fixture = Accepted::new().await;
    let cases = [
        Tamper {
            name: "revision",
            change: |r| r.lineage[0].1.0 += 1,
        },
        Tamper {
            name: "missing lineage",
            change: |r| r.lineage.clear(),
        },
        Tamper {
            name: "duplicate lineage",
            change: |r| r.lineage.push(r.lineage[0]),
        },
    ];
    let (root, mut db) = fixture.stopped().await;
    assert_eq!(
        NodeStore::inspect_facts(&root, network()).await.unwrap(),
        fixture.node.snapshot()
    );
    for case in cases {
        let mut admission = fixture.record().clone();
        (case.change)(&mut admission.accepted);
        let mut state = fixture.before.clone();
        assert_err!(
            state.apply_changes::<true>(
                fixture.node.now,
                &fixture.acceptance(admission.accepted.clone())
            ),
            NodeStoreError::Malformed
        );
        assert_eq!(state, fixture.before, "{}", case.name);

        #[expect(
            clippy::disallowed_methods,
            reason = "inject malformed audit evidence into a stopped store"
        )]
        sqlx::query("UPDATE provider_work SET admission = ?")
            .bind(canonical_dag_cbor(&admission).unwrap())
            .execute(&mut db)
            .await
            .unwrap();
        assert_err!(
            NodeStore::inspect_facts(&root, network()).await,
            NodeStoreError::Malformed
        );
    }
    let mut valid = fixture.before.clone();
    assert_eq!(
        valid
            .apply_changes::<true>(
                fixture.node.now,
                &fixture.acceptance(fixture.record().accepted.clone())
            )
            .unwrap(),
        Applied::Changed
    );
    assert_eq!(valid, fixture.node.snapshot());
}

#[tokio::test]
async fn restored_hold_must_cover_the_entire_accepted_budget_path() {
    let mut fixture = Accepted::new().await;
    let (root, mut db) = fixture.stopped().await;
    let (_, hold) = fixture.node.store.state().ledger().holds().next().unwrap();
    let mut altered = serde_json::to_value(hold).unwrap();
    altered["path"].as_array_mut().unwrap().pop().unwrap();
    let shortened: hellas_admission::Reservation = serde_json::from_value(altered).unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "inject a syntactically valid hold with a different budget path"
    )]
    sqlx::query("UPDATE provider_hold SET reservation = ?")
        .bind(canonical_dag_cbor(&shortened).unwrap())
        .execute(&mut db)
        .await
        .unwrap();
    db.close().await.unwrap();
    assert_err!(
        NodeStore::open(&root, network(), None, fixture.node.now).await,
        NodeStoreError::Ledger(super::super::ledger::LedgerError::InvalidPath)
            | NodeStoreError::Malformed
    );
}

/// Restore the original reservation even when lower limits preclude a new one.
#[tokio::test]
async fn replay_restores_a_reservation_without_rechecking_limits() {
    let mut fixture = Accepted::new().await;
    let mut lowered = fixture.before.clone();
    let budget = lowered
        .grant(fixture.request.authorization.grant_id)
        .unwrap()
        .budget;
    let mut definition = super::super::ledger::definition(&lowered.ledger, budget).unwrap();
    definition.revision.0 += 1;
    definition.limits = vec![crate::model::grant::budget::Limit::new(
        Meter::Requests,
        Window::Total,
        0,
    )];
    let now = fixture.node.now;
    fixture
        .node
        .store
        .configure_budget(definition.clone(), now)
        .await
        .unwrap();
    super::super::ledger::configure(&mut lowered.ledger, definition).unwrap();
    let changes = fixture.acceptance(fixture.record().accepted.clone());
    assert_err!(
        lowered.clone().apply_changes::<false>(now, &changes),
        NodeStoreError::Refused(hellas_admission::Refusal {
            why: hellas_admission::Why::Impossible(..),
            ..
        })
    );
    lowered.apply_changes::<true>(now, &changes).unwrap();
    fixture.node.store.close().await;
    let root = StoreLocation::for_test(fixture.node.path());
    assert_eq!(
        NodeStore::inspect_facts(&root, network()).await.unwrap(),
        lowered
    );
    assert_eq!(
        lowered
            .ledger
            .hold(super::super::ledger::hold(fixture.request.work()))
            .and_then(hellas_admission::Reservation::uniform_charge),
        Some(fixture.record().reserved)
    );
}

//! Grant accounting has no chain fixture. The same signed Fetch input used by
//! Work is admitted here without constructing financial channel terms.

use hellas_admission::Revision;
use hellas_auth::Digest;
use hellas_auth::authority::{GrantId, ResourceId, UnixMillis};
use hellas_private::StoreLocation;
use hellas_rpc::*;
use proptest::prelude::*;
use {crate::model::grant::budget::*, crate::model::grant::records::*, crate::model::grant::*};
use {
    hellas_admission::{Ask, Book, Discharged, HoldId, Refusal, Why},
    hellas_authority::work_store::grant::GrantOutcome,
    hellas_authority::work_store::grant::NodeStore,
    hellas_authority::work_store::grant::NodeStoreError,
    hellas_authority::work_store::grant::ledger::{self, LedgerError},
};

use crate::test_support::*;
mod budgets;
mod catalogue;
mod configuration;
mod input_tokens;
mod paid_policy;
mod pricing;
mod reservations;
mod resource_health;
#[derive(Clone, Copy, Debug)]
enum PolicyCopy {
    Catalogue,
    Current,
    History,
}
impl PolicyCopy {
    const ALL: [Self; 3] = [Self::Catalogue, Self::Current, Self::History];
    fn get_mut(self, snapshot: &mut serde_json::Value) -> &mut serde_json::Value {
        let pointer = match self {
            Self::Catalogue => "/catalogue/0",
            Self::Current => "/grants/0/policies/0",
            Self::History => "/history/0/policies/0",
        };
        snapshot.pointer_mut(pointer).unwrap()
    }
}

fn standing_query(store: &NodeStore) -> crate::model::grant::standing::StandingLocator {
    use crate::model::grant::standing::*;
    StandingLocator {
        provider: store.state().provider().unwrap().content_id(),
        grant: GrantId([1; 16]),
        client: hellas_channel::test_support::channel_client(principal(1).0),
        generation: 0,
    }
}
async fn standing(store: &mut NodeStore) -> crate::model::grant::standing::Standing {
    let query = standing_query(store);
    store
        .standing(query, &principal(2).1, vec![], UnixMillis(1_000))
        .unwrap()
}

fn work_node(path: &std::path::Path) -> Node {
    use {crate::test_support::ids, hellas_channel::test_support::actors::FRIEND};
    Node::bootstrap(path)
        .with_grant(
            ids::FRIEND_GRANT,
            Rights::new(authority(), FRIEND)
                .allow(
                    crate::grant_service::WORK_EXECUTE,
                    crate::grant_service::allowance_resource(authority(), ids::ALLOWANCE),
                )
                .valid_until(UnixMillis(100_000))
                .build(),
        )
        .with_allowance(Allowance::chat(ids::ALLOWANCE, FRIEND))
}

#[tokio::test]
async fn client_replays_its_journal_after_a_cancelled_append() {
    use hellas_authority::work_store::grant::{GrantChannelState, GrantClientStore};
    let dir = tempfile::tempdir().unwrap();
    let (mut provider, application) = setup(&dir.path().join("provider")).await;
    let offer = standing(&mut provider).await.offer;
    let (a, sig, input) = proposal(&provider, 1);
    let channel = GrantChannelState {
        id: a.channel_id,
        grant: a.grant_id,
        generation: 0,
        client: hellas_channel::test_support::channel_client(principal(1).0),
    };
    let location = StoreLocation::for_test(&dir.path().join("client"));
    let mut client = GrantClientStore::open(
        &location,
        network(),
        hellas_channel::test_support::software_enrollment(2, [2; 32]),
        channel,
        UnixMillis(1_000),
    )
    .await
    .unwrap();
    client
        .propose(&offer, a, &input, &principal(1).1, UnixMillis(1_000), None)
        .await
        .unwrap();
    let work = grant_work_id(network(), &a);
    let accepted = provider
        .accept(
            (&application, JOURNAL_AUTHORIZATION),
            a,
            sig,
            &input,
            &principal(2).1,
            UnixMillis(1_000),
        )
        .await
        .unwrap();
    // A gateway deadline drops the session future while the append is in flight.
    let (started, release) = client.pause_next_statement().await;
    {
        let mut cancelled = std::pin::pin!(client.accepted(work, accepted, UnixMillis(1_000)));
        tokio::select! {
            entered = started => entered.unwrap(),
            result = &mut cancelled => panic!("append completed before cancellation: {result:?}"),
        }
        assert!(futures::poll!(&mut cancelled).is_pending());
    }
    client.resume_statements(release).await;
    client
        .accepted(work, accepted, UnixMillis(1_000))
        .await
        .unwrap();
    assert_eq!(client.book().pending_proposal(), None);
    assert_eq!(client.next_nonce().unwrap(), 2);
}

#[tokio::test]
async fn acceptance_appends_exactly_one_frame() {
    use {crate::test_support::ids, hellas_channel::test_support::actors::FRIEND};
    let directory = tempfile::tempdir().unwrap();
    let mut node = work_node(directory.path()).build().await;
    let request = node.proposal(FRIEND, ids::ALLOWANCE, 1);
    let before = node.store.journal_len();
    let signature = node
        .accept(FRIEND, ids::FRIEND_GRANT, &request)
        .await
        .unwrap();
    let after = node.store.journal_len();
    assert_eq!(after, before + 1);
    node.now = UnixMillis(1001);
    assert_eq!(
        node.accept(FRIEND, ids::FRIEND_GRANT, &request)
            .await
            .unwrap(),
        signature
    );
    assert_eq!(node.store.journal_len(), after);
}

#[tokio::test]
async fn revising_terms_cannot_reset_spending() {
    use {crate::test_support::ids, hellas_channel::test_support::actors::FRIEND};
    let directory = tempfile::tempdir().unwrap();
    let mut node = work_node(directory.path()).build().await;
    let first = node.proposal(FRIEND, ids::ALLOWANCE, 1);
    node.accept(FRIEND, ids::FRIEND_GRANT, &first)
        .await
        .unwrap();
    node.dispatch(FRIEND, ids::FRIEND_GRANT, &first)
        .await
        .unwrap();
    node.finish(
        &first,
        Usage::Observed(Charge([1, 0, 2, 0, 0, 0, 0])),
        false,
    )
    .await;
    let mut terms = node.store.state().grant(ids::ALLOWANCE).unwrap().clone();
    terms.revision.0 += 1;
    let mut budget = ledger::definition(node.store.state().ledger(), terms.budget).unwrap();
    budget.revision.0 += 1;
    budget.limits = vec![Limit::new(Meter::Requests, Window::Total, 1)];
    node.store.configure_budget(budget, node.now).await.unwrap();
    node.store.define(terms.clone(), node.now).await.unwrap();
    assert_eq!(node.used(terms.budget, Meter::Requests), 1);
    let second = node.proposal(FRIEND, ids::ALLOWANCE, 2);
    let before = node.snapshot();
    assert_err!(node.accept(FRIEND, ids::FRIEND_GRANT, &second).await,
        NodeStoreError::Refused(Refusal { at, why: Why::Impossible(Meter::Requests, Window::Total, _), .. }) if at == terms.budget.key());
    assert_eq!(node.snapshot(), before);
}

fn configured_ledger(limits: Vec<Limit>, concurrent: u16) -> Book {
    let mut ledger = Book::default();
    configure_machine(&mut ledger, limits.clone(), concurrent).unwrap();
    for seed in [1, 3] {
        for definition in common_node::budgets(
            common_node::POOL,
            principal(seed).0,
            limits.clone(),
            concurrent,
        ) {
            if ledger.node(definition.node.key()).is_none() {
                ledger::configure(&mut ledger, definition).unwrap();
            }
        }
    }
    ledger
}

/// The machine's next budget definition, as host configuration writes it.
fn machine(book: &Book, limits: Vec<Limit>, concurrent: u16) -> BudgetDef {
    let revision =
        ledger::definition(book, BudgetNode::Machine).map_or(Revision(0), |d| d.revision);
    BudgetDef {
        node: BudgetNode::Machine,
        parent: None,
        revision: revision.next().unwrap(),
        limits,
        max_in_flight: std::num::NonZeroU16::new(concurrent).unwrap(),
    }
}
fn configure_machine(
    book: &mut Book,
    limits: Vec<Limit>,
    concurrent: u16,
) -> Result<(), LedgerError> {
    let definition = machine(book, limits, concurrent);
    ledger::configure(book, definition)
}
/// An immediate grant reservation of `charge` for `work` at `leaf`.
fn ask(work: Digest, leaf: BudgetNode, charge: Charge) -> Ask {
    Ask::immediate(HoldId(*work.as_bytes()), leaf.key(), charge)
}

impl super::State {
    /// This state after only a clock frame at `now`, as a live service ticks it.
    pub(crate) fn at(&self, now: UnixMillis) -> Self {
        let mut state = self.clone();
        state
            .apply(
                &super::state::Frame {
                    namespace: super::state::JOURNAL_NAMESPACE.into(),
                    now,
                    changes: vec![Change::Clock],
                },
                false,
            )
            .unwrap();
        state
    }
}

// Raw transitions are test fixtures for journal/accounting invariants, never host APIs.
use super::state::Change;
impl NodeStore {
    pub(crate) async fn configure_resource(
        &mut self,
        policy: GrantPolicy,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(now, super::state::Change::Resource(policy), true)
            .await
    }

    pub(crate) async fn configure_budget(
        &mut self,
        definition: BudgetDef,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(now, Change::Budget(definition), true).await
    }
    pub(crate) async fn configure_machine(
        &mut self,
        limits: Vec<Limit>,
        concurrent: u16,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let definition = machine(self.state().ledger(), limits, concurrent);
        self.commit(now, Change::Budget(definition), true).await
    }
    pub(crate) async fn define(
        &mut self,
        definition: GrantDef,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(now, Change::Define(definition), true).await
    }
    pub(crate) async fn bump_generation(
        &mut self,
        grant: GrantId,
        now: UnixMillis,
    ) -> Result<u64, NodeStoreError> {
        let generation = self
            .state()
            .generation(grant)
            .and_then(|n| n.checked_add(1))
            .ok_or(GrantError::Generation)?;
        self.commit(now, Change::Generation { grant, generation }, true)
            .await?;
        Ok(generation)
    }
    pub(crate) async fn repair_resource(
        &mut self,
        id: ResourceId,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(now, Change::RepairResource(id), true).await
    }
}

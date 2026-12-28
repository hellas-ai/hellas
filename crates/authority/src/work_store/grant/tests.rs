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
mod crash;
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
    fn get_mut(self, state: &mut super::State) -> &mut GrantPolicy {
        match self {
            Self::Catalogue => state.catalogue.values_mut().next().unwrap(),
            Self::Current => &mut state.grants.values_mut().next().unwrap().policies[0],
            Self::History => &mut state.history.values_mut().next().unwrap().policies[0],
        }
    }
}

/// Exercise the cold reader on deliberately inconsistent current rows.
async fn reopen_facts(state: &super::State) -> Result<super::State, NodeStoreError> {
    use super::{
        database::ProviderDb,
        db::{Database, Owner},
    };
    let root = tempfile::tempdir().unwrap();
    let directory = StoreLocation::for_test(root.path());
    let mut db = ProviderDb {
        inner: Database::open(&directory, Owner::Provider, true)
            .await
            .unwrap(),
        revision: 0,
    };
    db.commit(None, state, true).await.unwrap();
    db.inner.close().await;
    ProviderDb::inspect(&directory, state.network(), state.authority().authority()).await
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

pub(super) fn work_node(path: &std::path::Path) -> Node {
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

async fn open_client(
    path: &std::path::Path,
    a: &GrantJobAuthorizationV1,
) -> Result<crate::work_store::grant::GrantClientStore, NodeStoreError> {
    use crate::work_store::grant::{GrantChannelState, GrantClientStore};
    GrantClientStore::open(
        &StoreLocation::for_test(path),
        network(),
        hellas_channel::test_support::software_enrollment(2, [2; 32]),
        GrantChannelState {
            id: a.channel_id,
            grant: a.grant_id,
            generation: a.generation,
            client: hellas_channel::test_support::channel_client(principal(1).0),
        },
        UnixMillis(1_000),
    )
    .await
}

#[tokio::test]
async fn client_reconciles_an_acceptance_after_a_cancelled_commit() {
    let dir = tempfile::tempdir().unwrap();
    let (mut provider, application) = setup(&dir.path().join("provider")).await;
    let offer = standing(&mut provider).await.offer;
    let (a, sig, input) = proposal(&provider, 1);
    let mut client = open_client(&dir.path().join("client"), &a).await.unwrap();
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
    // A gateway deadline drops the session future while the commit is in flight.
    let (started, release) = client.pause_next_statement().await;
    {
        let mut cancelled = std::pin::pin!(client.accepted(work, accepted, UnixMillis(1_000)));
        tokio::select! {
            entered = started => entered.unwrap(),
            result = &mut cancelled => panic!("commit completed before cancellation: {result:?}"),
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
async fn acceptance_commits_exactly_once() {
    use {crate::test_support::ids, hellas_channel::test_support::actors::FRIEND};
    let directory = tempfile::tempdir().unwrap();
    let mut node = work_node(directory.path()).build().await;
    let request = node.proposal(FRIEND, ids::ALLOWANCE, 1);
    let before = node.store.commit_count();
    let signature = node
        .accept(FRIEND, ids::FRIEND_GRANT, &request)
        .await
        .unwrap();
    let after = node.store.commit_count();
    assert_eq!(after, before + 1);
    node.now = UnixMillis(1001);
    assert_eq!(
        node.accept(FRIEND, ids::FRIEND_GRANT, &request)
            .await
            .unwrap(),
        signature
    );
    assert_eq!(node.store.commit_count(), after);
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
    /// This state after only a clock advance at `now`, as a live service ticks it.
    pub(crate) fn at(&self, now: UnixMillis) -> Self {
        let mut state = self.clone();
        state.apply_changes::<false>(now, &[Change::Clock]).unwrap();
        state
    }
}

// Raw transitions are test fixtures for accounting invariants, never host APIs.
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

#[tokio::test]
async fn ownership_recovery_preserves_spent_usage_pending_jobs_and_nonce_history() {
    use hellas_auth::assert_err;
    let dir = tempfile::tempdir().unwrap();
    let (mut store, app) = setup(dir.path()).await;
    let (p1, s1, in1) = proposal(&store, 1);
    accept(&mut store, &app, (p1, s1, &in1), 1000)
        .await
        .unwrap();
    let id1 = grant_work_id(network(), &p1);
    dispatch(&mut store, &app, (p1.channel_id, id1), 1000)
        .await
        .unwrap();
    let obs = Usage::Observed(Charge([1, 0, 0, 0, 0, 0, 0]));
    finish(
        &mut store,
        (p1.channel_id, id1),
        GrantOutcome::Failed,
        obs,
        false,
        1000,
    )
    .await
    .unwrap();
    let (p2, s2, in2) = proposal(&store, 2);
    accept(&mut store, &app, (p2, s2, &in2), 1000)
        .await
        .unwrap();
    let id2 = grant_work_id(network(), &p2);
    dispatch(&mut store, &app, (p2.channel_id, id2), 1000)
        .await
        .unwrap();
    let (p3, s3, in3) = proposal(&store, 3);
    accept(&mut store, &app, (p3, s3, &in3), 1000)
        .await
        .unwrap();
    let admissions = store.state().admissions.clone();
    let auth = store.state().authority();
    let expected = auth.revision();
    let mut repl = auth.grant(auth.root_grant()).unwrap().spec().clone();
    repl.subject = principal(3).0;
    let before = store.commit_count();
    store.close().await;

    let loc = StoreLocation::for_test(dir.path());
    let own = hellas_auth::authority::Ownership::Recover { expected };
    let approval = common_node::approval_for(own, repl.clone(), repl);
    let (receipt, _) =
        NodeStore::recover_offline(&loc, network(), expected, approval, UnixMillis(1000))
            .await
            .unwrap();
    let mut recovered = NodeStore::open_initialized(&loc, network()).await.unwrap();
    assert_eq!(recovered.commit_count(), before + 1);
    assert_eq!(recovered.state().admissions, admissions);
    assert_eq!(recovered.state().ledger().holds().count(), 2);
    recovered.close().await;
    let mut store = reopen(dir.path(), 1001).await.unwrap();
    assert_eq!(store.state().authority().last_recovery(), Some(&receipt));
    assert_eq!(store.state().admissions, admissions);
    let book = store.state().channel(p2.channel_id).unwrap().job_book();
    assert_eq!(book.proposal_nonce_high_water(()), 3);
    assert_eq!(
        book.terminal_by_id(id1).unwrap().outcome.outcome,
        GrantOutcome::Failed
    );
    assert_eq!(
        book.terminal_by_id(id2).unwrap().outcome.outcome,
        GrantOutcome::Indeterminate
    );
    let id3 = grant_work_id(network(), &p3);
    assert_eq!(
        book.terminal_by_id(id3).unwrap().outcome.outcome,
        GrantOutcome::Released
    );
    assert_eq!(used(&store, BudgetNode::Machine, Meter::Requests), 2);
    assert_eq!(store.state().ledger().holds().count(), 0);
    let mut replay = p3;
    replay.delivery_deadline_ms.0 += 1;
    let rsig = principal(1)
        .1
        .sign_digest(grant_work_id(network(), &replay))
        .unwrap();
    assert_err!(
        accept(&mut store, &app, (replay, rsig, &in3), 1001).await,
        NodeStoreError::Authority(hellas_auth::authority::AuthorityError::Credential)
    );
}

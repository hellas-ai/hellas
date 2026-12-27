use super::*;
use crate::model::grant::budget::{Meter, Window};
use crate::test_support::*;
use {
    crate::work_store::grant::state::{Change, Frame, JOURNAL_NAMESPACE},
    hellas_channel::work_store::Applied,
};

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
        let mut node = Node::bootstrap(directory.path())
            .with_grant(
                ids::FRIEND_GRANT,
                Rights::new(authority(), FRIEND)
                    .allow(
                        crate::grant_service::WORK_EXECUTE,
                        crate::grant_service::allowance_resource(authority(), ids::ALLOWANCE),
                    )
                    .valid_until(UnixMillis(10_000))
                    .build(),
            )
            .with_allowance(Allowance::chat(ids::ALLOWANCE, FRIEND))
            .build()
            .await;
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
    fn frame(&self, execution: ExecutionRecord) -> Frame {
        Frame {
            namespace: JOURNAL_NAMESPACE.into(),
            now: self.node.now,
            changes: vec![Change::Accepted {
                authorization: self.request.authorization,
                client_signature: self.request.signature,
                provider_signature: self.provider_signature,
                charge: self.record().reserved,
                selection: self.record().selection,
                execution,
            }],
        }
    }
}

#[tokio::test]
async fn replay_requires_the_exact_authorized_lineage() {
    struct Tamper {
        name: &'static str,
        change: fn(&mut ExecutionRecord),
    }
    let fixture = Accepted::new().await;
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
    for case in cases {
        let mut execution = fixture.record().accepted.clone();
        (case.change)(&mut execution);
        let mut state = fixture.before.clone();
        assert_err!(
            state.apply(&fixture.frame(execution), true),
            NodeStoreError::Malformed
        );
        assert_eq!(state, fixture.before, "{}", case.name);
    }
    let mut valid = fixture.before.clone();
    assert_eq!(
        valid
            .apply(&fixture.frame(fixture.record().accepted.clone()), true)
            .unwrap(),
        Applied::Changed
    );
    assert_eq!(valid, fixture.node.snapshot());
}

/// Ruling 1: replay is reconstruction. A reservation admitted under earlier
/// limits is restored even where a fresh admission would now be refused.
#[tokio::test]
async fn replay_restores_a_reservation_without_rechecking_limits() {
    let fixture = Accepted::new().await;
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
    super::super::ledger::configure(&mut lowered.ledger, definition).unwrap();
    let frame = fixture.frame(fixture.record().accepted.clone());
    assert_err!(
        lowered.clone().apply(&frame, false),
        NodeStoreError::Refused(hellas_admission::Refusal {
            why: hellas_admission::Why::Impossible(..),
            ..
        })
    );
    lowered.apply(&frame, true).unwrap();
    assert_eq!(
        lowered
            .ledger
            .hold(super::super::ledger::hold(fixture.request.work()))
            .and_then(hellas_admission::Reservation::uniform_charge),
        Some(fixture.record().reserved)
    );
}

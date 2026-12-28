//! Pure plans over borrowed grant state and a sampled clock. Live changes
//! enforce admission limits. Restoration verifies already authorized charges
//! and their recorded lineage independently.

use super::admission::{ExecutionRecord, reserve_for_selection};
use super::state::{Change, State};
use super::store::MAX_OPEN_JOBS;
use super::{
    ChannelId, GrantJobAuthorizationV1, GrantOutcome, NodeStoreError, Signature, SignedResult,
};
use crate::model::grant::ChannelClient;
use crate::model::grant::budget::UsageObservation;
use crate::model::grant::records::GrantError;
use hellas_auth::Digest;
use hellas_auth::authority::UnixMillis;
use hellas_channel::model::work::WorkResultOutcome;
use hellas_channel::work_store::{Applied, JobPhase};
use hellas_rpc::protocol::invocation::fetch::FetchSelection;

#[derive(Clone, Copy)]
pub struct GrantFacts<'a> {
    state: &'a State,
    at: UnixMillis,
}

pub fn decide_grant(state: &State, now: UnixMillis) -> GrantFacts<'_> {
    GrantFacts {
        state,
        at: now.max(state.now()),
    }
}

/// A checked proposal and the exact application authorizing its acceptance.
#[derive(Clone)]
pub struct GrantCommand {
    pub authorization: GrantJobAuthorizationV1,
    pub client_signature: Signature,
    pub provider_signature: Signature,
    pub selection: Option<FetchSelection>,
    pub execution: ExecutionRecord,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GrantDuplicate {
    Accepted(Signature),
    Unknown { at: UnixMillis },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompleteOutcome {
    RecordedResult,
    Failed,
    Released,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GrantDecision<T = ()> {
    pub status: T,
    pub transition: Option<GrantEffect>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GrantEffect {
    pub next: Box<State>,
    pub new_obligation: bool,
}

impl<T> GrantDecision<T> {
    fn unchanged(status: T) -> Self {
        Self {
            status,
            transition: None,
        }
    }
}

impl GrantFacts<'_> {
    pub fn apply(
        self,
        changes: &[Change],
        new_obligation: bool,
    ) -> Result<GrantDecision, NodeStoreError> {
        let mut next = self.state.clone();
        let transition = match next.apply_changes::<false>(self.at, changes)? {
            Applied::Redundant => None,
            Applied::Changed if next.ledger.holds().count() > MAX_OPEN_JOBS => {
                return Err(GrantError::StateCapacity.into());
            }
            Applied::Changed => Some(GrantEffect {
                next: Box::new(next),
                new_obligation,
            }),
        };
        Ok(GrantDecision {
            status: (),
            transition,
        })
    }

    pub fn accept(self, command: GrantCommand) -> Result<GrantDecision<Signature>, NodeStoreError> {
        let GrantCommand {
            authorization,
            client_signature,
            provider_signature,
            selection,
            execution,
        } = command;
        let policy = self.state.policy_for(&authorization)?;
        let charge = reserve_for_selection(policy, selection, &authorization)?;
        let change = Change::Accepted {
            authorization,
            client_signature,
            provider_signature,
            charge,
            selection,
            execution,
        };
        let plan = self.apply(&[change], true)?;
        Ok(GrantDecision {
            status: provider_signature,
            transition: plan.transition,
        })
    }

    /// Authenticate even a duplicate. Only a new proposal must meet current terms.
    pub fn precheck(
        self,
        a: &GrantJobAuthorizationV1,
        client: ChannelClient,
        client_signature: &Signature,
    ) -> Result<GrantDuplicate, NodeStoreError> {
        let id = self
            .state
            .authenticate_proposal(a, client, client_signature)?;
        if let Some(channel) = self.state.channel(a.channel_id) {
            let book = channel.job_book();
            if let Some(job) = book.job_by_id(id) {
                if job.authorization() != a || job.client_signature() != *client_signature {
                    return Err(GrantError::Signature.into());
                }
                return Ok(GrantDuplicate::Accepted(
                    job.provider_signature().ok_or(NodeStoreError::Malformed)?,
                ));
            }
            if let Some(t) = book.terminal_by_id(id) {
                if t.outcome.authorization != *a || t.outcome.client_signature != *client_signature
                {
                    return Err(GrantError::Signature.into());
                }
                return Ok(GrantDuplicate::Accepted(t.outcome.provider_signature));
            }
        }
        Ok(GrantDuplicate::Unknown { at: self.at })
    }

    pub fn dispatch(
        self,
        channel: ChannelId,
        work: Digest,
        execution: ExecutionRecord,
    ) -> Result<GrantDecision, NodeStoreError> {
        let prior = self.state;
        if prior.channel_binding(channel).is_none() {
            return Err(GrantError::Unauthorized.into());
        }
        let admission = prior
            .admission(channel, work)
            .ok_or(NodeStoreError::Malformed)?;
        if !admission.accepted.same_application(&execution) {
            return Err(GrantError::Unauthorized.into());
        }
        if admission.dispatched.is_some() {
            return Ok(GrantDecision::unchanged(()));
        }
        self.apply(
            &[Change::Dispatched {
                channel,
                work,
                execution,
            }],
            false,
        )
    }

    pub fn complete(
        self,
        channel: ChannelId,
        work: Digest,
        result: Option<SignedResult>,
        observation: UsageObservation,
    ) -> Result<GrantDecision<CompleteOutcome>, NodeStoreError> {
        let at = self.at;
        let Some(job) = self
            .state
            .channel(channel)
            .and_then(|c| c.job_book().job_by_id(work))
        else {
            return Ok(GrantDecision::unchanged(CompleteOutcome::Released));
        };
        let (outcome, result, observation, status) = match job.phase() {
            JobPhase::Accepted => (
                GrantOutcome::Released,
                None,
                UsageObservation::Unknown,
                CompleteOutcome::Released,
            ),
            JobPhase::Running | JobPhase::Streaming => {
                // Late output cannot satisfy the deadline, but verified usage still settles.
                let on_time = result.filter(|_| at <= job.authorization().terminal_deadline_ms);
                let outcome = if on_time
                    .as_ref()
                    .is_some_and(|signed| signed.result.outcome == WorkResultOutcome::Finished)
                {
                    GrantOutcome::Finished
                } else {
                    GrantOutcome::Failed
                };
                let status = if on_time.is_some() {
                    CompleteOutcome::RecordedResult
                } else {
                    CompleteOutcome::Failed
                };
                (outcome, on_time, observation, status)
            }
            _ => return Err(NodeStoreError::Malformed),
        };
        let change = Change::Terminal {
            channel,
            work,
            outcome,
            result,
            observation,
        };
        let plan = self.apply(&[change], false)?;
        Ok(GrantDecision {
            status,
            transition: plan.transition,
        })
    }

    /// Release accepted jobs and charge interrupted execution in one commit.
    pub fn recover(self) -> Result<GrantDecision, NodeStoreError> {
        let prior = self.state;
        let mut changes = Vec::new();
        let pending = prior.channels.iter().flat_map(|(id, c)| {
            c.book
                .jobs()
                .map(|j| (ChannelId(*id), j.work_id(), j.phase()))
        });
        for (channel, work, phase) in pending {
            let (outcome, observation) = if phase == JobPhase::Accepted {
                (GrantOutcome::Released, UsageObservation::Unknown)
            } else {
                let admission = prior
                    .admission(channel, work)
                    .ok_or(NodeStoreError::Malformed)?;
                (
                    GrantOutcome::Indeterminate,
                    admission
                        .recovery_charge()
                        .map_or(UsageObservation::Unknown, UsageObservation::Unverified),
                )
            };
            changes.push(Change::Terminal {
                channel,
                work,
                outcome,
                result: None,
                observation,
            });
        }
        if changes.is_empty() {
            if self.at == prior.now() {
                return Ok(GrantDecision::unchanged(()));
            }
            // Advancing the durable clock and pruning at startup create no new
            // obligation. Retained evidence above the admission limit must not
            // prevent reopening the authority to revoke access.
            changes.push(Change::Clock);
        }

        self.apply(&changes, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::grant::budget::{Charge, Limit, Meter, Usage, Window};
    use crate::model::grant::records::{GrantError, grant_producer};
    use crate::test_support::{Allowance, Node, Proposal, Rights, authority, ids};
    use hellas_channel::test_support::actors::{FRIEND, PROVIDER};

    fn same_refusal(x: &NodeStoreError, y: &NodeStoreError) {
        use NodeStoreError::*;
        match (x, y) {
            (Grant(a), Grant(b)) => assert_eq!(a, b),
            (Refused(a), Refused(b)) => assert_eq!(a, b),
            (Ledger(a), Ledger(b)) => assert_eq!(a, b),
            (Channel(a), Channel(b)) => assert_eq!(a, b),
            (Authority(a), Authority(b)) => assert_eq!(a, b),
            (Malformed, Malformed) => {}
            _ => panic!("unexpected refusals {x:?} and {y:?}"),
        }
    }

    fn repeat<T: std::fmt::Debug + PartialEq>(
        plan: impl Fn() -> Result<T, NodeStoreError>,
    ) -> Result<T, NodeStoreError> {
        let first = plan();
        match (&first, &plan()) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(a), Err(b)) => same_refusal(a, b),
            other => panic!("non-deterministic plan {other:?}"),
        }
        first
    }

    // Check the full candidate and the capacity class against independently applied changes.
    fn changed<T: std::fmt::Debug + PartialEq>(
        plan: GrantDecision<T>,
        status: T,
        new_obligation: bool,
    ) -> State {
        assert_eq!(plan.status, status);
        let effect = plan.transition.unwrap();
        assert_eq!(effect.new_obligation, new_obligation);
        *effect.next
    }

    fn compare_grant_traces(prior: &State, steps: &[(Change, bool)], depth: usize) {
        if depth == 0 {
            return;
        }
        for (change, new_obligation) in steps {
            let at = UnixMillis(prior.now().0 + u64::from(matches!(change, Change::Clock)));
            let changes = std::slice::from_ref(change);
            let mut expected = prior.clone();
            let actual = repeat(|| decide_grant(prior, at).apply(changes, *new_obligation));
            assert_eq!(prior, &expected);
            let next = match (expected.apply_changes::<false>(at, changes), actual) {
                (Ok(Applied::Changed), Ok(plan)) => {
                    assert_eq!(changed(plan, (), *new_obligation), expected);
                    &expected
                }
                (Ok(Applied::Redundant), Ok(plan)) => {
                    assert!(plan.transition.is_none());
                    prior
                }
                (Err(a), Err(b)) => {
                    same_refusal(&a, &b);
                    prior
                }
                other => panic!("grant commit diverged for {change:?}: {other:?}"),
            };
            compare_grant_traces(next, steps, depth - 1);
        }
    }

    #[tokio::test]
    async fn grant_restore_and_live_admission_have_distinct_checks() {
        let dir = tempfile::tempdir().unwrap();
        let rights = Rights::new(authority(), FRIEND)
            .allow(
                crate::grant_service::WORK_EXECUTE,
                crate::grant_service::allowance_resource(authority(), ids::ALLOWANCE),
            )
            .valid_until(UnixMillis(100_000))
            .build();
        let node = Node::bootstrap(dir.path())
            .with_grant(ids::FRIEND_GRANT, rights)
            .with_allowance(
                Allowance::chat(ids::ALLOWANCE, FRIEND)
                    .with_limits(vec![Limit::new(Meter::Requests, Window::Total, 1)])
                    .with_concurrency(1),
            )
            .build()
            .await;

        let caller = node.caller(FRIEND);
        let client = ChannelClient::of(&caller).unwrap();
        let (p1, p2, t0) = (
            node.proposal(FRIEND, ids::ALLOWANCE, 1),
            node.proposal(FRIEND, ids::ALLOWANCE, 2),
            node.now,
        );
        let initial = node.store.state();
        let precheck = |state: &State, p: &Proposal, at| match repeat(|| {
            decide_grant(state, at).precheck(&p.authorization, client, &p.signature)
        })? {
            GrantDuplicate::Unknown { at: effective } => {
                assert_eq!(effective, at.max(state.now()));
                state.check_terms(&p.authorization, client, effective)?;
                Ok(None)
            }
            GrantDuplicate::Accepted(sig) => Ok(Some(sig)),
        };
        assert_eq!(precheck(initial, &p1, t0).unwrap(), None);
        let expired = UnixMillis(p1.authorization.acceptance_deadline_ms.0 + 1);
        assert!(matches!(
            precheck(initial, &p1, expired),
            Err(NodeStoreError::Grant(GrantError::Expired))
        ));

        let policy = initial.policy_for(&p1.authorization).unwrap();
        let channel = p1.authorization.channel_id;
        let work = p1.work();
        let context = hellas_channel::job::WorkContext {
            network: initial.network(),
            channel: channel.0,
            client: client.signer(),
            provider: grant_producer(initial.provider().unwrap()).unwrap(),
        };
        let acceptance = |state: &State, p: &Proposal| {
            let selection = hellas_channel::job::check_input(
                &context,
                &(&p.authorization).into(),
                &policy.invocation_policy,
                &p.input,
            )
            .unwrap()
            .fetch();
            let execution =
                ExecutionRecord::capture(state, (&caller, ids::FRIEND_GRANT), ids::ALLOWANCE, t0)
                    .unwrap();
            let provider_signature = PROVIDER.node_key().sign_digest(p.work()).unwrap();
            let command = GrantCommand {
                authorization: p.authorization,
                client_signature: p.signature,
                provider_signature,
                selection,
                execution: execution.clone(),
            };
            let change = Change::Accepted {
                authorization: p.authorization,
                client_signature: p.signature,
                provider_signature,
                selection,
                execution,
                charge: reserve_for_selection(policy, selection, &p.authorization).unwrap(),
            };
            (command, change)
        };
        let (first, acc1) = acceptance(initial, &p1);
        let sig1 = first.provider_signature;
        let exec = first.execution.clone();
        let plan = repeat(|| decide_grant(initial, t0).accept(first.clone())).unwrap();
        let accepted = changed(plan, sig1, true);
        let mut expected = initial.clone();
        assert_eq!(
            expected
                .apply_changes::<false>(t0, std::slice::from_ref(&acc1))
                .unwrap(),
            Applied::Changed
        );
        assert_eq!(accepted, expected);
        assert!(
            decide_grant(&accepted, t0)
                .accept(first)
                .unwrap()
                .transition
                .is_none()
        );

        let (second, mut over) = acceptance(&accepted, &p2);
        let release = |work| Change::Terminal {
            channel,
            work,
            outcome: GrantOutcome::Released,
            result: None,
            observation: UsageObservation::Unknown,
        };
        let dispatch = Change::Dispatched {
            channel,
            work,
            execution: exec.clone(),
        };
        let mut disabled = accepted.grant(ids::ALLOWANCE).unwrap().clone();
        compare_grant_traces(
            initial,
            &[
                (acc1, true),
                (over.clone(), true),
                (dispatch, false),
                (release(work), false),
                (Change::Clock, true),
                (Change::Define(disabled.clone()), true),
            ],
            3,
        );

        // Restoration can exceed live limits, but must still verify lineage and signatures.
        assert!(matches!(
            repeat(|| decide_grant(&accepted, t0).accept(second.clone())),
            Err(NodeStoreError::Refused(_))
        ));
        let mut restored = accepted.clone();
        let extra = std::slice::from_ref(&over);
        assert!(matches!(
            decide_grant(&accepted, t0).apply(extra, true),
            Err(NodeStoreError::Refused(_))
        ));
        assert_eq!(
            restored.apply_changes::<true>(t0, extra).unwrap(),
            Applied::Changed
        );
        assert!(
            restored
                .admission(p2.authorization.channel_id, p2.work())
                .is_some()
        );
        assert!(matches!(
            accepted
                .clone()
                .apply_changes::<true>(UnixMillis(t0.0 + 1), extra),
            Err(NodeStoreError::Malformed)
        ));
        let Change::Accepted {
            client_signature, ..
        } = &mut over
        else {
            unreachable!()
        };
        *client_signature = p1.signature;
        assert!(matches!(
            accepted.clone().apply_changes::<true>(t0, &[over]),
            Err(NodeStoreError::Grant(GrantError::Signature))
        ));

        // One recovery commitment must cover both releases.
        let plan = repeat(|| decide_grant(&restored, t0).recover()).unwrap();
        restored
            .apply_changes::<false>(t0, &[release(work), release(p2.work())])
            .unwrap();
        assert_eq!(changed(plan, (), false), restored);

        let dispatch = |state: &State| {
            repeat(|| decide_grant(state, t0).dispatch(channel, work, exec.clone())).unwrap()
        };
        let running = changed(dispatch(&accepted), (), false);
        assert!(dispatch(&running).transition.is_none());
        disabled.revision = disabled.revision.next().unwrap();
        disabled.enabled = false;
        let plan =
            repeat(|| decide_grant(&running, t0).apply(&[Change::Define(disabled.clone())], true))
                .unwrap();
        let revoked = changed(plan, (), true);
        assert!(matches!(
            precheck(&revoked, &p2, t0),
            Err(NodeStoreError::Grant(GrantError::Paused))
        ));
        assert_eq!(precheck(&revoked, &p1, expired).unwrap(), Some(sig1));

        let terminal = |s: &State| {
            s.channel(channel)
                .unwrap()
                .job_book()
                .terminal_by_id(work)
                .unwrap()
                .outcome
                .outcome
        };
        let released = repeat(|| {
            decide_grant(&accepted, t0).complete(channel, work, None, UsageObservation::Unknown)
        })
        .unwrap();
        let released = changed(released, CompleteOutcome::Released, false);
        assert_eq!(terminal(&released), GrantOutcome::Released);
        assert_eq!(precheck(&released, &p1, expired).unwrap(), Some(sig1));

        let obs = UsageObservation::for_test(Usage::Observed(Charge([1, 0, 2, 0, 0, 0, 0])), false);
        let late = UnixMillis(p1.authorization.terminal_deadline_ms.0 + 1);
        let failed =
            repeat(|| decide_grant(&running, late).complete(channel, work, None, obs)).unwrap();
        let failed = changed(failed, CompleteOutcome::Failed, false);
        assert_eq!(terminal(&failed), GrantOutcome::Failed);
        let mut expected = running.clone();
        expected
            .apply_changes::<false>(
                late,
                &[Change::Terminal {
                    channel,
                    work,
                    outcome: GrantOutcome::Failed,
                    result: None,
                    observation: obs,
                }],
            )
            .unwrap();
        assert_eq!(failed, expected);

        let at = UnixMillis(t0.0 + 5);
        let recovered = changed(
            repeat(|| decide_grant(&running, at).recover()).unwrap(),
            (),
            false,
        );
        assert_eq!(terminal(&recovered), GrantOutcome::Indeterminate);
        assert_eq!(recovered.now(), at);
        assert!(
            repeat(|| decide_grant(&recovered, at).recover())
                .unwrap()
                .transition
                .is_none()
        );
    }
}

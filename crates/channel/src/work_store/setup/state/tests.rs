use super::*;
use crate::test_support::channel as fixture;

#[test]
fn a_signed_opening_is_kept_until_its_horizon() {
    const LATE: u64 = fixture::HORIZON;
    let offer = fixture::signed_offer(fixture::setup_offer(), fixture::provider_policy());
    let [_, proposed, signed] = fixture::setup_revisions();
    for side in Side::ALL {
        let peer = PeerId::from_bytes([7; 32]);
        let offered = SetupState::new(side, peer, offer.clone()).unwrap();
        let mut opening = offered.clone();
        opening.extend(signed.clone()).unwrap();
        let decide = |state: &SetupState, height, live: bool, funded| {
            let mut next = state.clone();
            let decision = next.observe(&FinalizedSetup {
                height,
                certified_at_ms: 0,
                payload: fixture::payload_at(height),
                payment: live.then(fixture::payment_object),
                record: None,
                funded,
                query: state.query(),
            });
            (next, decision.unwrap())
        };
        // A source can be older than the coins it does not show.
        assert_eq!(decide(&offered, 5, false, false).1, SetupDecision::Wait);
        assert_eq!(
            decide(&offered, LATE - 1, false, true).1,
            SetupDecision::Expired
        );
        assert_eq!(decide(&opening, 5, false, false).1, SetupDecision::Wait);
        assert_eq!(
            decide(&opening, LATE - 1, false, true).1,
            SetupDecision::Wait
        );
        assert_eq!(
            decide(&opening, LATE, false, true).1,
            SetupDecision::Expired
        );
        // Only the provider sends the Open.
        let submit = SetupDecision::SubmitOpen(Box::new(signed.open().unwrap()));
        let expected = [SetupDecision::Wait, submit];
        assert_eq!(decide(&opening, 5, false, true).1, expected[side.index()]);

        // A client that missed the provider's answer waits just the same.
        if side == Side::A {
            let mut unanswered = offered.clone();
            unanswered.extend(proposed.clone()).unwrap();
            assert_eq!(
                decide(&unanswered, LATE - 1, false, true).1,
                SetupDecision::Wait
            );
        }

        // The first sight of the channel is final.
        let origin = SetupOrigin {
            edge: signed.edge(),
            height: 7,
            payload: fixture::payload_at(7),
        };
        let (live, complete) = decide(&opening, 7, true, false);
        assert_eq!(complete, SetupDecision::Complete(origin));
        assert_eq!(decide(&live, 6, false, true).1, SetupDecision::Wait);
        assert_eq!(decide(&live, LATE, false, false).1, complete);
    }
}

/// A buyer that gives up while its opening is saved finds it when it comes
/// back. Otherwise it would fund a second channel.
#[tokio::test]
async fn an_opening_whose_caller_gave_up_is_listed() {
    let root = tempfile::tempdir().unwrap();
    let setups = fixture::setups(root.path(), Side::A);
    let resources = fixture::setup_resources(root.path(), fixture::client()).await;
    let offer = fixture::signed_offer(fixture::setup_offer(), fixture::provider_policy());
    let (entered, release) = setups.database().pause_next_commit().await;
    tokio::select! {
        created = setups.create(PeerId::from_bytes([7; 32]), offer, resources) => {
            panic!("the save was not paused: {:?}", created.err())
        }
        paused = entered => paused.unwrap(),
    }
    let (openings, ()) = tokio::join!(setups.all(), async { drop(release) });
    assert_eq!(openings.unwrap().len(), 1);
}

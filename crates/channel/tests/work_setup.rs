//! A ready channel is bound to its policy, live edge and finalized height.
use hellas_channel::{
    model::setup::{ObservedChannel, WorkChannelDescriptor, WorkSetupError},
    test_support::channel as fixture,
};
use hellas_kernel::{ChannelRecord, Side, StartId, StartKind};

#[test]
fn readiness_tracks_the_committed_edge_and_contest_at_a_single_height() {
    let descriptor = fixture::descriptor();
    assert_eq!(
        WorkChannelDescriptor::decode(&descriptor.encode().unwrap()).unwrap(),
        descriptor
    );
    let payment = fixture::payment_object();
    let at = fixture::CURSOR;
    let live = fixture::observed_at(at, &payment, None);
    let ready = descriptor.check_ready(&live).unwrap();
    assert!(ready.check_caught_up(at).is_ok());
    assert!(matches!(
        ready.check_caught_up(at - 1),
        Err(WorkSetupError::CursorBehind { .. })
    ));
    assert!(matches!(
        descriptor.check_ready(&ObservedChannel {
            settlement: None,
            payment: None,
            ..live
        }),
        Err(WorkSetupError::NotLive { .. })
    ));
    assert!(matches!(
        descriptor.check_ready(&ObservedChannel {
            settlement: None,
            height: fixture::HORIZON,
            ..live
        }),
        Err(WorkSetupError::HorizonPassed { .. })
    ));
    let record = ChannelRecord {
        edge: fixture::edge(),
        start_id: StartId::from_bytes([8; 32]),
        start_height: at,
        kind: StartKind::By(Side::A),
        claim: 0,
        lanes: [0, 0],
        spoke: [true, false],
        slashed: [false, false],
        exit: [false, false],
    };
    assert_eq!(
        descriptor.check_ready(&fixture::observed_at(at, &payment, Some(&record))),
        Err(WorkSetupError::PendingClose)
    );
}

#[test]
fn private_policy_and_public_timing_must_match_the_offered_terms() {
    let policy = fixture::provider_policy();
    let terms = fixture::payment_terms();
    let mut changed = terms;
    changed.timing.response += 1;
    assert!(policy.admit(fixture::edge(), changed).is_err());
    let mut changed = terms;
    changed.private_policy_commitment[0] ^= 1;
    assert!(policy.admit(fixture::edge(), changed).is_err());
}

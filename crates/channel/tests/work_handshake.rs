//! The two endpoints exchange and retain the same executable channel Open.
use hellas_channel::{
    test_support::{channel as fixture, transport::transport_pair},
    work_handshake::{
        PaymentAdmission, SetupEndpoint, SetupService, apply_setup_exchange,
        prepare_setup_exchange, send_setup_exchange,
    },
};
use hellas_kernel::Side;

#[tokio::test]
async fn the_exchanged_open_and_each_sides_close_descriptor_survive_restart() {
    let roots = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let offer = fixture::setup_offer();
    let edge = offer.edge();
    let mut a = SetupEndpoint::new(
        fixture::open_setup_store(roots[0].path(), fixture::network(), edge, Side::A).await,
        fixture::client(),
        PaymentAdmission::Proposes(Box::new(fixture::provider_policy())),
    );
    let mut b = SetupEndpoint::new(
        fixture::open_setup_store(roots[1].path(), fixture::network(), edge, Side::B).await,
        fixture::provider(),
        PaymentAdmission::Admits(Box::new(fixture::provider_policy())),
    );
    b.import(&offer.encode()).await.unwrap();
    let service = SetupService::new(b);
    let (transport, server) = transport_pair();
    let task = fixture::serve_setup(server, service.clone());
    for revision in [1, 3] {
        let request = prepare_setup_exchange(&a);
        if revision == 3 {
            let refused = service
                .exchange_authorized(&request, async |_| {
                    Err::<(), _>("shared resource changed".into())
                })
                .await;
            assert!(matches!(
                refused.outcome,
                Some(hellas_rpc::pb::work::exchange_setup_response::Outcome::Refused(_))
            ));
            assert!(service.state().await.unwrap().close_descriptor().is_none());
        }
        let response = send_setup_exchange(transport.clone(), request.clone())
            .await
            .unwrap();
        if revision == 3 {
            let armed = service
                .exchange_authorized(&request, async |_| {
                    Err::<(), _>("shared resource changed".into())
                })
                .await;
            assert_eq!(armed, response);
        }
        let repeated = send_setup_exchange(transport.clone(), request)
            .await
            .unwrap();
        assert_eq!(response, repeated);
        apply_setup_exchange(&mut a, response).await.unwrap();
        assert_eq!(a.state().revision(), Some(revision));
        if revision == 1 {
            a.propose_payment().await.unwrap();
        }
    }
    let bytes = a.state().bundle_bytes().unwrap().to_vec();
    assert!(a.state().open_tx().is_some());
    drop(a);
    fixture::stop(task).await;
    service.close().await;
    drop(service);
    for side in Side::ALL {
        let store =
            fixture::open_setup_store(roots[side.index()].path(), fixture::network(), edge, side)
                .await;
        assert_eq!(store.state().bundle_bytes().unwrap(), bytes.as_slice());
        assert_eq!(
            store.state().close_descriptor().unwrap().channel().edge(),
            edge
        );
    }
}

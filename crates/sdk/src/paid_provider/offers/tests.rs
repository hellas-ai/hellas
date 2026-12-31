use super::*;
use hellas_channel::test_support::channel as fixture;
use hellas_private::StoreLocation;

fn offered() -> SignedPaidOffer {
    fixture::signed_offer(fixture::setup_offer(), fixture::provider_policy())
}

#[test]
fn a_signed_offer_binds_its_policy_and_addresses() {
    let original = serde_json::to_value(offered()).unwrap();
    for (field, value) in [
        ("policy", serde_json::json!(9)),
        ("addresses", serde_json::json!(["127.0.0.1:9001"])),
    ] {
        let mut changed = original.clone();
        match field {
            "policy" => changed["offer"][field]["fixed_price"] = value,
            _ => changed["offer"][field] = value,
        }
        let signed: SignedPaidOffer = serde_json::from_value(changed).unwrap();
        assert!(signed.check().is_err(), "mutated {field}");
    }
}

#[tokio::test]
async fn redial_timeout_returns_timed_out_while_connect_error_returns_unavailable() {
    use hellas_chain::genesis::{Chain, ChainProfile};
    use hellas_channel::test_support::{channel::anchor_at, context};
    use hellas_channel::work::{AnchorCertification as Cert, OBSERVATION_MAX_AGE};
    use std::time::Duration;
    use tokio::io::AsyncReadExt as _;
    use tokio_tungstenite::accept_async_with_config as accept_ws;

    async fn wt<T>(s: u64, f: impl Future<Output = T>) -> T {
        let d = Duration::from_secs(s);
        tokio::select! { o = f => o, () = context().sleep(d) => panic!("timeout") }
    }
    let case = |stall: bool| async move {
        let (root, ctx) = (tempfile::tempdir().unwrap(), context());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", l.local_addr().unwrap());
        let p = ChainProfile::known(Chain::Devnet);
        let p = p.with_validators(vec![url.clone()]).unwrap();
        let v = Arc::new(hellas_chain::proof_verify::ProofVerifier::for_profile(&p).unwrap());
        let loc = StoreLocation::for_test(root.path());
        let chain = crate::work_config::WorkConfig::for_chain(p, &loc).unwrap();
        let (_, rx) = tokio::sync::watch::channel(WorkSettings {
            chain,
            addresses: vec![],
        });
        let offers = OfferChain::new(rx, context());
        let srv = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let ws = accept_ws(s, Some(hellas_wire::ws::websocket_config()))
                .await
                .unwrap();
            drop(hellas_wire::ws::accept_upgraded(ws, None).unwrap());
            if stall {
                let (mut s2, _) = l.accept().await.unwrap();
                let _ = s2.read_to_end(&mut Vec::new()).await;
            }
        });
        let abort = srv.abort_handle();
        let c = wt(5, RemoteLightClient::connect(url, v)).await.unwrap();
        wt(5, c.carrier_closed()).await;
        if !stall {
            wt(5, srv).await.unwrap();
        }
        offers.source.lock().await.client = Some(c);
        let t0 = ctx.current();
        let cert = wt(20, offers.certifies(anchor_at(1))).await;
        let want = [Cert::Unavailable, Cert::TimedOut][stall as usize];
        let fast =
            !stall || ctx.current().duration_since(t0).unwrap_or_default() < OBSERVATION_MAX_AGE;
        assert!(cert == want && fast && offers.source.lock().await.client.is_none());
        abort.abort();
    };
    tokio::join!(case(true), case(false));
}

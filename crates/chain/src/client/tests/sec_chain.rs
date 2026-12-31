//! Regression tests for chain client failover, verified floors, subscription
//! retries, and carrier handoffs (SEC-CHAIN-01/02/03, M7–M11, L6).

use super::*;
use crate::{execution::test_support::*, proof_verify::ProofVerifier};
use commonware_codec::Encode as _;
use commonware_consensus::Heightable as _;
use commonware_cryptography::Digestible as _;
use commonware_runtime::Clock as _;
use hellas_channel::test_support::context;
use hellas_rpc::pb::services::light_client::{LightClientHandler, LightClientServer};
use hellas_rpc::{call::*, pb::chain::FinalizedBlock as PbBlock};
use hellas_wire::{WireCode, WireStatus, ws};
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Notify, task::JoinHandle};

const LATEST: FinalizedBlockQuery = FinalizedBlockQuery::Latest;
const BOUND: Duration = Duration::from_secs(15);
type TipRes = Result<Option<FinalizedBlock>, QueryError>;
type LatReq = GetLatestBlockRequest;
type LatRes = GetLatestBlockResponse;
type BlkReq = GetFinalizedBlockRequest;
type BlkRes = GetFinalizedBlockResponse;

fn blocks(n: usize) -> (Arc<ProofVerifier>, Vec<FinalizedBlock>) {
    let cm = consensus_fixture(0);
    let tid = hex::encode(cm.assembler.identity().encode());
    let trust = hellas_genesis::TrustDocument {
        schema_version: hellas_genesis::TRUST_SCHEMA_VERSION,
        network_id: crate::domain::TEST_NETWORK.as_str().into(),
        genesis_sha256: hex::encode([0; 32]),
        epochs: vec![hellas_genesis::TrustEpoch {
            epoch: 0,
            start_height: 0,
            end_height: None,
            threshold_identity: tid,
        }],
    };
    let (mut prev, mut out) = (index_genesis(), Vec::with_capacity(n));
    for i in 0..n {
        let next = index_block(&prev, Digest::from([5 + i as u8; 32]), vec![]);
        let snapshot = LatestBlock {
            height: next.height().get(),
            payload: next.digest(),
            state_root: next.state_root(),
            finalization: finality_envelope(&cm, &next),
        };
        out.push(FinalizedBlock {
            snapshot,
            block: next.encode().to_vec(),
        });
        prev = next;
    }
    let v = Arc::new(ProofVerifier::with_digest(trust, [0; 32]).unwrap());
    (v, out)
}

fn snap(s: LatestBlock) -> FinalizedSnapshot {
    FinalizedSnapshot {
        height: s.height,
        payload: s.payload.to_vec(),
        state_root: s.state_root.to_vec(),
        finalization: s.finalization,
    }
}
fn resp(b: Option<FinalizedBlock>) -> BlkRes {
    let block = b.map(|b| PbBlock {
        snapshot: Some(snap(b.snapshot)),
        block: b.block,
    });
    BlkRes { block }
}
async fn within<T>(d: Duration, f: impl Future<Output = T>) -> Option<T> {
    tokio::select! { o = f => Some(o), () = context().sleep(d) => None }
}
async fn dial(u: &str, v: &Arc<ProofVerifier>, r: &[String]) -> RemoteLightClient {
    RemoteLightClient::connect(u, v.clone())
        .await
        .unwrap()
        .with_validators(r)
}

/// `sub`: `None` refuses; `Some(empty)` stays live; `Some(non-empty)` pushes front then EOFs (repeating last).
#[derive(Clone, Default)]
struct Mock {
    tip: Arc<Mutex<Option<TipRes>>>,
    applied: Arc<Mutex<Option<TipRes>>>,
    silent: Arc<AtomicBool>,
    subs: Arc<AtomicUsize>,
    sub: Arc<Mutex<Option<VecDeque<FinalizedBlock>>>>,
    drop_conn: Arc<Notify>,
}
impl Mock {
    fn new(b: &FinalizedBlock) -> Self {
        let m = Self::default();
        *m.tip.lock().unwrap() = Some(Ok(Some(b.clone())));
        *m.sub.lock().unwrap() = Some(VecDeque::new());
        m
    }
    async fn get(&self, app: bool) -> Result<Option<FinalizedBlock>, WireStatus> {
        if self.silent.load(SeqCst) {
            std::future::pending::<()>().await;
        }
        let b = app.then(|| self.applied.lock().unwrap().clone()).flatten();
        b.or_else(|| self.tip.lock().unwrap().clone())
            .unwrap()
            .map_err(WireStatus::from)
    }
    async fn serve(self) -> (String, JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", l.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let rr = Arc::new(WorkResponseRoute::default());
            let gr = Arc::new(GeneralSubmitRoute::default());
            let cfg = Some(ws::websocket_config());
            while let Ok((s, _)) = l.accept().await {
                let (h, rr, gr) = (self.clone(), rr.clone(), gr.clone());
                tokio::spawn(async move {
                    if let Ok(w) = tokio_tungstenite::accept_async_with_config(s, cfg).await
                        && let Ok(t) = ws::accept_upgraded(w, None)
                    {
                        let mk = || LightClientServer(h.clone(), rr.clone(), gr.clone());
                        let run = hellas_wire::serve_dispatched(t, "t", Some(16), mk);
                        tokio::select! { _ = run => {}, () = h.drop_conn.notified() => {} }
                    }
                });
            }
        });
        (url, task)
    }
}

macro_rules! unimpl_rpc {
    ($($n:ident($($t:ty),*) -> $r:ty;)*) => {$(
        async fn $n(&self, $(_: $t),*) -> Result<$r, WireStatus> { Err(WireStatus::new(WireCode::Unimplemented, "unused")) }
    )*};
}
#[allow(refining_impl_trait)]
impl LightClientHandler for Mock {
    unimpl_rpc! {
        get_object_proofs(GetObjectProofsRequest) -> GetObjectProofsResponse; get_objects(GetObjectProofsRequest) -> GetObjectsResponse;
        get_finalization(GetFinalizationRequest) -> GetFinalizationResponse; get_validators(GetValidatorsRequest) -> GetValidatorsResponse;
        submit_tx(SubmitTxRequest, hellas_wire::TransportContext) -> SubmitTxResponse;
        submit_work_response(SubmitWorkResponseRequest, hellas_wire::TransportContext) -> SubmitTxResponse;
        subscribe_activity(SubscribeActivityRequest) -> ResponseStream<ActivityEvent>;
        get_relay_info(GetRelayInfoRequest) -> GetRelayInfoResponse; get_consensus_info(GetConsensusInfoRequest) -> GetConsensusInfoResponse;
    }
    async fn get_latest_block(&self, _: LatReq) -> Result<LatRes, WireStatus> {
        let latest = self.get(false).await?.map(|b| snap(b.snapshot));
        Ok(LatRes { latest })
    }
    async fn get_finalized_block(&self, _: BlkReq) -> Result<BlkRes, WireStatus> {
        Ok(resp(self.get(false).await?))
    }
    async fn get_applied_finalized_block(&self, _: BlkReq) -> Result<BlkRes, WireStatus> {
        Ok(resp(self.get(true).await?))
    }
    async fn subscribe_finalized(&self, _: LatReq) -> Result<ResponseStream<BlkRes>, WireStatus> {
        self.subs.fetch_add(1, SeqCst);
        let b = match &mut *self.sub.lock().unwrap() {
            None => return Err(WireStatus::new(WireCode::ResourceExhausted, "full")),
            Some(q) if q.is_empty() => {
                let s = async_stream::stream! { yield Ok(resp(None)); std::future::pending::<()>().await; };
                return Ok(ResponseStream::new(s));
            }
            Some(q) if q.len() == 1 => q[0].clone(),
            Some(q) => q.pop_front().unwrap(),
        };
        let items = [Ok(resp(None)), Ok(resp(Some(b)))];
        Ok(ResponseStream::new(futures_util::stream::iter(items)))
    }
}

#[tokio::test]
async fn a_submission_to_a_silent_validator_ends() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _upgraded = tokio_tungstenite::accept_async(stream).await;
        std::future::pending::<()>().await
    });
    let submit = Duration::from_millis(200);
    let limits = Limits {
        submit,
        ..Limits::default()
    };
    let client = RemoteLightClient::connect_with_limits(url, limits, blocks(1).0)
        .await
        .unwrap();
    let tx = crate::domain::test_channel::TestChannel::new(0).open();
    let outcome = within(BOUND, client.submit_tx(tx)).await.expect("ended");
    assert!(matches!(outcome, Err(QueryError::SubmitTimeout(limit)) if limit == submit));
    assert!(client.sources.connection().faulty());
}

#[tokio::test]
async fn chain_client_failover_invariants() {
    let (v, bs) = blocks(6);
    let second = &bs[1];
    let (ma, mok) = (Mock::new(second), Mock::new(second));
    let ((ua, ta), (uok, tok)) = (ma.clone().serve().await, mok.clone().serve().await);

    // SEC-CHAIN-02 + M7 + M9 exclusion: normal lag valid; finalized behind applied errs w/o blame when overtaken, blames sequentially.
    let c = dial(&ua, &v, &[]).await;
    let s = &c.sources;
    let a0 = s.ask();
    s.active().finalized = 2;
    let lag = s.commit(&a0, Tip::Applied, true, BOUND, Ok(Some(1_u64)), |h| *h);
    assert!(lag.unwrap() == Some(1) && !s.connection().faulty());
    let ok = c.get_applied_finalized_block(LATEST).await.unwrap();
    assert!(ok.is_some());
    let stale = s.commit(&a0, Tip::Finalized, true, BOUND, Ok(Some(1_u64)), |h| *h);
    assert!(stale.is_err() && !s.connection().faulty());
    *ma.tip.lock().unwrap() = Some(Ok(Some(bs[0].clone())));
    assert!(c.get_latest_block().await.is_err() && s.connection().faulty());
    assert!(c.get_finalized_block(LATEST).await.is_err());
    *ma.tip.lock().unwrap() = Some(Ok(Some(second.clone())));
    s.active().excluded.insert("a".into(), 1);
    let pair = ["a".into(), "b".into()];
    assert!(s.active().is_excluded(&pair, "a") && !s.active().is_excluded(&pair[..1], "a"));

    // M8: 1-route refusal releases seeking while failed watcher stays alive & unpolled; 2-route fails over.
    *ma.sub.lock().unwrap() = None;
    let c = dial(&ua, &v, std::slice::from_ref(&ua)).await;
    let sib = c.clone();
    let mut retained = c.watch_finalized();
    let r = within(BOUND, retained.next()).await.unwrap();
    assert!(matches!(r, Err(QueryError::StateUnavailable(_))) && !sib.needs_finalized_source());
    let got = sib.get_latest_block().await.unwrap().unwrap();
    assert_eq!(got, second.snapshot);
    drop(retained);
    let pair_c = dial(&ua, &v, &[ua.clone(), uok.clone()]).await;
    let sub = pair_c.finalized_blocks();
    assert!(within(BOUND, sub).await.unwrap().is_ok() && mok.subs.swap(0, SeqCst) > 0);

    // M10 in-place reconnect without hang; M9 faulty applied failover; M11 masked fault seek.
    *ma.sub.lock().unwrap() = Some(VecDeque::new());
    let c = dial(&ua, &v, &[ua.clone(), uok]).await;
    let c = c.with_source_budget(Duration::from_millis(200));
    let mut w = c.watch_finalized();
    ma.drop_conn.notify_waiters();
    within(BOUND, c.carrier_closed()).await.expect("closed");
    *ma.applied.lock().unwrap() = Some(Err(QueryError::NotYetApplied));
    let app = || c.get_applied_finalized_block(LATEST);
    let r = within(BOUND, w.read(app)).await.expect("hang");
    assert!(matches!(r, Err(QueryError::NotYetApplied)) && mok.subs.load(SeqCst) == 0);
    assert!(!c.needs_finalized_source());
    let mut bad = second.clone();
    *bad.snapshot.finalization.last_mut().unwrap() ^= 1;
    *ma.applied.lock().unwrap() = Some(Ok(Some(bad)));
    let moved = within(BOUND, w.read(app)).await.unwrap().unwrap().unwrap();
    assert!(moved.snapshot == second.snapshot && mok.subs.load(SeqCst) > 0);
    mok.silent.store(true, SeqCst);
    let mask = || async { Ok::<_, QueryError>(c.get_latest_block().await.ok().flatten()) };
    assert!(w.read(mask).await.unwrap().is_none() && c.needs_finalized_source());

    // L6: advancing tips survive > MAX_FAILURES short EOFs; repeated identical tip + EOF fails.
    *ma.tip.lock().unwrap() = Some(Ok(Some(bs[5].clone())));
    *ma.sub.lock().unwrap() = Some(bs.into());
    let ce = dial(&ua, &v, &[]).await;
    let mut be = ce.finalized_blocks().await.unwrap();
    while ce.verified_height() < 6 {
        within(BOUND, be.next()).await.unwrap().unwrap();
    }
    let mut r = Ok(());
    while r.is_ok() {
        r = within(BOUND, be.next()).await.unwrap();
    }
    assert!(matches!(r, Err(QueryError::ChannelClosed)));
    ta.abort();
    tok.abort();
}

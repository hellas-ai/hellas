//! Watchers use a durable payer certificate and the finalized height to settle a channel.
use hellas_auth::Digest;
use hellas_channel::{
    test_support::channel::admit_payment,
    test_support::{
        channel::{self as fixture, Checked, checked_job, serve_work as serve, stop},
        transport::transport_pair,
    },
    work::{PaidEndpoint, PaymentError, WorkService},
    work_close::{BlockSourceError, CloseProgress, TxSink, contested_close},
};
use hellas_kernel::{ChannelAction, ChannelRecord, Side, StartId, StartKind, Tx};
use hellas_rpc::services::work::WorkClientImpl;
use std::sync::Mutex;
/// A sink that keeps what it was handed.
#[derive(Default)]
struct Mempool {
    submitted: Mutex<Vec<Tx>>,
}

impl Mempool {
    fn taken(&self) -> Vec<Tx> {
        std::mem::take(&mut *self.submitted.lock().unwrap())
    }
}

impl TxSink for Mempool {
    async fn submit(&self, tx: Tx) -> Result<hellas_rpc::SubmitTxOutcome, BlockSourceError> {
        self.submitted.lock().unwrap().push(tx);
        Ok(hellas_rpc::SubmitTxOutcome::Enqueued)
    }
}

/// One `AdmitCertificate` over a live transport.
async fn pay_over_wire(
    service: &WorkService,
    client: &mut PaidEndpoint,
    id: Digest,
) -> Result<u64, PaymentError> {
    let (transport, server) = transport_pair();
    let serving = serve(server, service.clone());
    let outcome = admit_payment(&WorkClientImpl::new(transport), client, id).await;
    stop(serving).await;
    outcome
}

/// One job, all the way through: checked and paid for. The provider's
/// journal holds one client-signed certificate at `PRICE`.
async fn paid_job() -> Checked {
    let mut fixture = checked_job().await;
    let id = fixture.id;
    pay_over_wire(&fixture.service, &mut fixture.client, id)
        .await
        .expect("the fixture job is paid");
    fixture
}

#[tokio::test]
async fn the_worker_durably_answers_an_understatement_and_reoffers_until_included() {
    let paid = paid_job().await;
    let edge = fixture::payment_object();
    let start = fixture::CURSOR + 1;
    let record = ChannelRecord {
        edge: fixture::edge(),
        start_id: StartId::from_bytes([8; 32]),
        start_height: start,
        kind: StartKind::By(Side::A),
        claim: 0,
        lanes: [0, 0],
        spoke: [true, false],
        slashed: [false; 2],
        exit: [true, false],
    };
    let read = fixture::observed_at(start, &edge, Some(&record));
    let sink = Mempool::default();
    for _ in 0..2 {
        assert_eq!(
            paid.service.advance_close(&read, &sink).await.unwrap(),
            CloseProgress::Opened {
                start_id: record.start_id
            }
        );
        let txs = sink.taken();
        let [Tx::Move { action }] = txs.as_slice() else {
            panic!("one turn answer")
        };
        let ChannelAction::Raise {
            cert,
            side,
            start_id,
            ..
        } = &action.action
        else {
            panic!("durable certificate answers the turn")
        };
        assert_eq!((*side, *start_id), (Side::B, record.start_id));
        assert_eq!(
            (cert.cert.payer, cert.cert.cumulative),
            (Side::A, fixture::PRICE)
        );
    }
    let terms = fixture::payment_terms();
    let answered = ChannelRecord {
        lanes: [fixture::PRICE, 0],
        spoke: [true, true],
        ..record
    };
    let channel = paid.ready.channel();
    assert!(contested_close(channel, &edge, &answered, start + terms.timing.evidence - 1).is_err());
    let mature = start + terms.timing.evidence;
    let close = contested_close(channel, &edge, &answered, mature).unwrap();
    assert!(matches!(close, Tx::Close { .. }));
}

#[tokio::test]
async fn expiry_submission_keeps_the_close_in_flight() {
    let paid = paid_job().await;
    let edge = fixture::payment_object();
    let sink = Mempool::default();
    let before = fixture::observed_at(fixture::HORIZON - 1, &edge, None);
    assert_eq!(
        paid.service.advance_close(&before, &sink).await.unwrap(),
        CloseProgress::Nothing
    );
    assert!(sink.taken().is_empty());

    let due = fixture::observed_at(fixture::HORIZON, &edge, None);
    let progress = paid.service.advance_close(&due, &sink).await.unwrap();
    assert_eq!(
        progress,
        CloseProgress::ExpirySubmitted {
            outcome: hellas_rpc::SubmitTxOutcome::Enqueued,
        }
    );
    assert!(matches!(sink.taken().as_slice(),
        [Tx::Move { action }] if matches!(action.action, ChannelAction::Expire)
    ));
}

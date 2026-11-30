//! Feed real watcher moves into the kernel and inspect the resulting worker coin.
use crate::execution::working_set::BlockWorkingSet;
use hellas_channel::{
    test_support::{channel as f, transport::transport_pair},
    work::{PaymentError, admit_payment},
    work_close::{BlockSourceError, TxSink},
};
use hellas_kernel::{
    BlockHash, BlockHeight, ChannelAction, ChannelRecord, Context, Payout, Secp256k1Verifier, Side,
    State, Tx, channel_record_slot, parse_channel_record,
};
use hellas_rpc::services::work::WorkClientImpl;
use std::sync::Mutex;

#[derive(Default)]
struct Submitted(Mutex<Vec<Tx>>);

impl TxSink for Submitted {
    async fn submit(&self, tx: Tx) -> Result<hellas_rpc::SubmitTxOutcome, BlockSourceError> {
        self.0.lock().unwrap().push(tx);
        Ok(hellas_rpc::SubmitTxOutcome::Enqueued)
    }
}

impl Submitted {
    fn take(&self) -> Tx {
        let mut txs = self.0.lock().unwrap();
        assert_eq!(txs.len(), 1);
        txs.pop().unwrap()
    }
}

fn apply(store: BlockWorkingSet, height: u64, tx: &Tx) -> BlockWorkingSet {
    let mut state = State::new(store);
    let context = Context::new(
        f::network(),
        BlockHeight::new(height),
        BlockHash::from_bytes(f::payload_at(height - 1)),
    );
    state.apply(context, &Secp256k1Verifier::new(), tx).unwrap();
    state.into_store()
}

fn record(store: &BlockWorkingSet) -> ChannelRecord {
    let edge = f::payment_edge();
    parse_channel_record(
        store.registry_chunk(channel_record_slot(f::network(), edge)),
        edge,
    )
    .unwrap()
    .unwrap()
}

async fn pay(job: &mut f::Checked) -> Result<u64, PaymentError> {
    let (transport, server) = transport_pair();
    let serving = f::serve_work(server, job.service.clone());
    let result = admit_payment(&WorkClientImpl::new(transport), &mut job.client, job.id).await;
    f::stop(serving).await;
    result
}

#[tokio::test]
async fn late_certificates_pay_the_worker_only_when_the_contest_covers_them() {
    for (opener, before_start, missed_window) in [
        (Side::B, true, false),
        (Side::B, false, false),
        (Side::A, false, false),
        (Side::B, false, true),
    ] {
        let verifying = opener == Side::B && !before_start && !missed_window;
        let mut job = if verifying {
            f::delivered_job().await
        } else {
            let mut job = f::checked_job().await;
            job.client.pay(job.id).await.unwrap();
            job
        };
        let held = if opener == Side::B {
            job.service.prepare_close().await.unwrap()
        } else {
            let terms = hellas_kernel::Terms::channel(f::payment_terms());
            let validity = hellas_kernel::Validity {
                from: f::CURSOR,
                through: f::CURSOR + 2,
            };
            let digest = hellas_kernel::start_digest(
                f::network(),
                f::payment_edge(),
                terms.hash(),
                Side::A,
                0,
                None,
                validity,
            );
            hellas_kernel::Move {
                edge: f::payment_edge(),
                terms,
                action: ChannelAction::Start {
                    opener: Side::A,
                    own: 0,
                    owed: None,
                    validity,
                    auth: hellas_kernel::PartyAuth::owner(f::client().sign(digest)),
                },
            }
        };
        assert!(matches!(
            &held.action,
            ChannelAction::Start { owed: None, .. }
        ));
        if before_start {
            assert!(matches!(
                pay(&mut job).await,
                Err(PaymentError::AwaitingConfirmation {
                    cumulative: f::PRICE
                })
            ));
            assert_eq!(job.service.prepare_close().await.unwrap(), held);
        }
        let edge = f::payment_object();
        let id = f::payment_edge();
        let mut store = BlockWorkingSet::new();
        store.insert_edge_slot(id, Some(edge));
        store.insert_registry_chunk_slot(channel_record_slot(f::network(), id), None);
        let start_height = f::CURSOR + 1;
        store = apply(store, start_height, &Tx::move_action(held));
        let mut height = start_height;
        let mut contest = record(&store);
        let sink = Submitted::default();
        if opener == Side::A {
            // A's false zero claim reaches the worker before A's signed payment.
            let read = f::observed_at(height, &edge, Some(&contest));
            job.service.advance_close(&read, &sink).await.unwrap();
            let concession = sink.take();
            assert!(
                matches!(&concession, Tx::Move { action } if matches!(action.action, ChannelAction::Concede { side: Side::B, .. }))
            );
            height += 1;
            store = apply(store, height, &concession);
            contest = record(&store);
        }
        if opener == Side::B {
            if verifying {
                // Start has finalized while the earlier job is still in flight.
                // The payer verifies and signs before its own observer learns of Start.
                assert!(job.client.state().payment(job.id).is_none());
                job.client
                    .verified(job.id, &f::bundle(f::NONCE))
                    .await
                    .unwrap();
                job.client.pay(job.id).await.unwrap();
            }
            let read = f::observed_at(height, &edge, Some(&contest));
            let concession = job.client.respond_to_close(&read).await.unwrap();
            height += 1;
            store = apply(store, height, &concession);
            contest = record(&store);
        }
        if !before_start {
            if missed_window {
                height = start_height + f::TEST_TIMING.response;
            }
            job.service
                .advance_close(&f::observed_at(height, &edge, Some(&contest)), &sink)
                .await
                .unwrap();
            assert!(sink.0.lock().unwrap().is_empty());
            let status = pay(&mut job).await;
            if missed_window {
                assert!(matches!(
                    status,
                    Err(PaymentError::CooperativeOnly {
                        cumulative: f::PRICE
                    })
                ));
            } else {
                assert!(matches!(
                    status,
                    Err(PaymentError::AwaitingConfirmation {
                        cumulative: f::PRICE
                    })
                ));
            }
        }
        if !missed_window {
            let read = f::observed_at(height, &edge, Some(&contest));
            job.service.advance_close(&read, &sink).await.unwrap();
            let response = sink.take();
            {
                assert!(
                    matches!(&response, Tx::Move { action } if matches!(action.action, ChannelAction::Raise { side: Side::B, .. }))
                );
                assert_eq!(
                    job.service
                        .with_state(|s| s.max_executable_certificate(Side::A))
                        .await
                        .unwrap(),
                    0
                );
            }
            height += 1;
            store = apply(store, height, &response);
            contest = record(&store);
            assert_eq!(contest.lanes[0], f::PRICE);
            job.service
                .advance_close(&f::observed_at(height, &edge, Some(&contest)), &sink)
                .await
                .unwrap();
            assert_eq!(pay(&mut job).await.unwrap(), f::PRICE);
        } else {
            assert_eq!(
                job.service
                    .with_state(|s| s.max_executable_certificate(Side::A))
                    .await
                    .unwrap(),
                0
            );
            assert_eq!(
                job.service
                    .with_state(|s| s.last_payment(Side::A).unwrap().certificate.cumulative)
                    .await
                    .unwrap(),
                f::PRICE
            );
        }
        let end = start_height + f::TEST_TIMING.response.max(f::TEST_TIMING.evidence);
        job.service
            .advance_close(&f::observed_at(end, &edge, Some(&contest)), &sink)
            .await
            .unwrap();
        let close = sink.take();
        let Tx::Close { outputs, .. } = &close else {
            panic!("expected a mature close")
        };
        for (index, payout) in outputs.iter().enumerate() {
            store.insert_coin_slot(payout.id(id, index), None);
        }
        store = apply(store, end, &close);
        // The responder also receives the ten-unit understatement penalty.
        let worker_value = if missed_window {
            64
        } else if opener == Side::A {
            84
        } else {
            74
        };
        let coin = Payout::new(f::provider().party_key(), worker_value).id(id, 1);
        assert_eq!(store.coin(coin).unwrap().value(), worker_value);
    }
}

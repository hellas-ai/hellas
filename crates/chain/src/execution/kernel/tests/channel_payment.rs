//! Feed real watcher moves into the kernel and inspect the resulting worker coin.
use crate::execution::working_set::BlockWorkingSet;
use hellas_channel::{
    model::setup::{ObservedChannel, SettlementEvidence},
    test_support::{channel as f, current, transport::transport_pair},
    work::PaymentError,
    work_close::{
        BlockSourceError, CloseChannel as _, TxSink, agreed_close, contested_close, prepare_agreed,
    },
    work_store::ReceiptSettlement,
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
    let edge = f::edge();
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
    let result = f::admit_payment(&WorkClientImpl::new(transport), &mut job.client, job.id).await;
    f::stop(serving).await;
    result
}

#[tokio::test]
async fn late_certificates_pay_the_worker_only_when_the_contest_covers_them() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ClosePath {
        ObservedRaise,
        MissedRaise,
        Omitted,
        Agreed,
    }
    use ClosePath::*;
    for (opener, before_start, path) in [
        (Side::B, true, ObservedRaise),
        (Side::B, false, ObservedRaise),
        (Side::A, false, ObservedRaise),
        (Side::B, false, Omitted),
        (Side::B, false, Agreed),
        (Side::B, false, MissedRaise),
    ] {
        let missed_window = matches!(path, Omitted | Agreed);
        let verifying = opener == Side::B && !before_start && !missed_window;
        let mut job = if verifying {
            f::delivered_job().await
        } else {
            let mut job = f::checked_job().await;
            job.client.pay(job.id, current()).await.unwrap();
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
                f::edge(),
                terms.hash(),
                Side::A,
                0,
                None,
                validity,
            );
            hellas_kernel::Move {
                edge: f::edge(),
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
        let id = f::edge();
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
                job.client.pay(job.id, current()).await.unwrap();
            }
            let read = f::observed_at(height, &edge, Some(&contest));
            let concession = job.client.respond_to_close(&read, current()).await.unwrap();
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
                        .with_state(|s| s.banked_cumulative(Side::A))
                        .await
                        .unwrap(),
                    0
                );
            }
            height += 1;
            store = apply(store, height, &response);
            contest = record(&store);
            assert_eq!(contest.lanes[0], f::PRICE);
            if path != MissedRaise {
                job.service
                    .advance_close(&f::observed_at(height, &edge, Some(&contest)), &sink)
                    .await
                    .unwrap();
                assert_eq!(pay(&mut job).await.unwrap(), f::PRICE);
            }
        } else {
            assert_eq!(
                job.service
                    .with_state(|s| s.banked_cumulative(Side::A))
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
        let (close_height, close) = match path {
            Agreed => {
                let read = f::observed_at(height, &edge, Some(&contest));
                job.client.observe(&read, current()).await.unwrap();
                let worker = {
                    let mut driver = job.service.drive().unwrap();
                    let mut journal = driver.store().await.unwrap();
                    prepare_agreed(&mut journal, &f::provider(), None)
                        .await
                        .unwrap()
                };
                let payer = job.client.agree_close(Some(&worker)).await.unwrap();
                (
                    height,
                    agreed_close(job.ready.channel(), &read, [payer, worker]).unwrap(),
                )
            }
            MissedRaise => (
                end,
                contested_close(job.ready.channel(), &edge, &contest, end).unwrap(),
            ),
            ObservedRaise | Omitted => {
                job.service
                    .advance_close(&f::observed_at(end, &edge, Some(&contest)), &sink)
                    .await
                    .unwrap();
                (end, sink.take())
            }
        };
        // The Close lands in the block after the last read that showed the edge.
        let close_height = close_height + 1;
        let Tx::Close { outputs, .. } = &close else {
            panic!("expected a mature close")
        };
        for (index, payout) in outputs.iter().enumerate() {
            store.insert_coin_slot(payout.id(id, index), None);
        }
        store = apply(store, close_height, &close);
        // The responder also receives the ten-unit understatement penalty.
        let worker_value = if path == Omitted {
            64
        } else if opener == Side::A {
            84
        } else {
            74
        };
        let coin = Payout::new(f::provider().party_key(), worker_value).id(id, 1);
        assert_eq!(store.coin(coin).unwrap().value(), worker_value);
        assert!(store.edge(id).is_none());
        let Tx::Close { proof, .. } = &close else {
            unreachable!()
        };
        let lanes = match proof {
            hellas_kernel::Proof::Agreed { lanes, .. } => *lanes,
            hellas_kernel::Proof::Contested { .. } => contest.lanes,
            _ => unreachable!(),
        };
        let evidence = SettlementEvidence {
            edge: id,
            height: close_height,
            payload: f::payload_at(close_height),
            lanes,
            payouts: outputs.iter().copied().collect(),
        };
        let settlement = hellas_channel::model::setup::Settlement::Verified(evidence.clone());
        let read = ObservedChannel {
            payment: None,
            record: None,
            settlement: Some(&settlement),
            ..f::observed_at(close_height + 1, &edge, None)
        };
        let absent = ObservedChannel {
            settlement: None,
            ..read
        };
        job.service.observe_absence(id, &absent).await.unwrap();
        assert!(matches!(
            pay(&mut job).await,
            Err(PaymentError::AwaitingConfirmation {
                cumulative: f::PRICE
            })
        ));
        job.service.advance_close(&read, &sink).await.unwrap();
        let expected = if path == Omitted {
            assert!(matches!(
                pay(&mut job).await,
                Err(PaymentError::SettledShort {
                    cumulative: f::PRICE,
                    paid: 0,
                    shortfall: f::PRICE
                })
            ));
            ReceiptSettlement::SettledShort {
                paid: 0,
                shortfall: f::PRICE,
            }
        } else {
            assert_eq!(pay(&mut job).await.unwrap(), f::PRICE);
            ReceiptSettlement::Paid { amount: f::PRICE }
        };
        {
            let mut driver = job.service.drive().unwrap();
            let mut journal = driver.store().await.unwrap();
            journal.rotate().await.unwrap();
            let content = journal.content_store();
            journal.close().await.unwrap();
            content.close().await;
        }
        let journal = f::store_at(
            job.provider_root.path(),
            &job.ready,
            Side::B,
            close_height + 1,
        )
        .await;
        assert_eq!(journal.state().receipt_settlement(job.id), Some(expected));
        assert_eq!(journal.state().settlement(), Some(&evidence));
        assert_eq!(
            journal.state().banked_cumulative(Side::A),
            lanes[Side::A.index()]
        );
    }
}

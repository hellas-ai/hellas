//! A paid job over two synced full nodes, from one atomic Open through the final coins.
use crate::{
    domain::TEST_NETWORK,
    test_support::devnet::{Devnet, DevnetConfig, GenesisOwner, OwnerKind, run as run_qmdb},
    work_blocks::{
        WorkBlocks, advance_paid_work_clock,
        test_channel::{PRICE, journal, offer, signer},
    },
    work_view::{CloseRecovery, FinalizedWorkView, WorkChannelQuery, WorkChannelSnapshot},
};
use commonware_runtime::{Clock as _, Supervisor as _};
use hellas_channel::{
    model::{
        bundle::ChannelSetup,
        setup::{ReadyChannel, Settlement, WorkChannelDescriptor},
    },
    test_support::{
        channel::{AnsweringBackend, endpoint, serve_work as serve},
        current,
    },
    work::{
        ClientChannel as _, JobProposal, PaymentError, RunOutcome, WorkService, propose_work,
        run_accepted_work,
    },
    work_close::{CloseProgress, TxSink},
    work_open::{SetupProgress, advance_setup, setup_query},
    work_store::{ReceiptSettlement, TerminalOutcome},
};
use hellas_client::work::{
    CollectResultOutcome, CollectedResult, collect_result, payment::pay_for_result,
};
use hellas_kernel::{
    ChannelAction, Move, PartyAuth, Payout, Secp256k1Verifier, Side, Terms, Tx, Validity,
    start_digest,
};
use hellas_wire::{TransportContext, mux::MuxTransport};
use std::{
    collections::BTreeSet,
    sync::{Arc, atomic::Ordering},
};

struct Opened {
    service: WorkService,
    client: hellas_channel::work::ClientService,
    ready: ReadyChannel,
}

async fn snapshot(devnet: &Devnet, node: usize, setup: &ChannelSetup) -> WorkChannelSnapshot {
    devnet
        .light_client(node)
        .work_channel_snapshot(WorkChannelQuery {
            edge: setup.edge(),
            funding: BTreeSet::new(),
        })
        .await
        .unwrap()
        .unwrap()
        .into_inner()
}

async fn open_channel(
    devnet: &mut Devnet,
    setup: &ChannelSetup,
    descriptor: &WorkChannelDescriptor,
    roots: &[tempfile::TempDir; 2],
) -> Opened {
    let verifier = Secp256k1Verifier::new();
    let mut a = journal(roots[0].path(), Side::A, setup, descriptor).await;
    let mut b = journal(roots[1].path(), Side::B, setup, descriptor).await;
    let blocks = WorkBlocks::new(devnet.light_client(0));
    let query = setup_query(b.state()).unwrap();
    let keys = WorkChannelQuery {
        edge: query.edge,
        funding: query.funding.clone(),
    };
    let before = blocks
        .work_channel_snapshot(keys.clone())
        .await
        .unwrap()
        .unwrap()
        .finalized_setup(&query)
        .unwrap();
    assert_eq!(before.live_funding, query.funding);
    assert_eq!(
        advance_setup(&before, &blocks, &mut b, &verifier, current())
            .await
            .unwrap()
            .progress,
        SetupProgress::Submitted {
            outcome: crate::SubmitTxOutcome::Enqueued
        }
    );
    assert_eq!(devnet.seal().await.txs().len(), 1);
    let opened = blocks
        .work_channel_snapshot(keys.clone())
        .await
        .unwrap()
        .unwrap()
        .finalized_setup(&query)
        .unwrap();
    let other = devnet
        .light_client(1)
        .work_channel_snapshot(keys)
        .await
        .unwrap()
        .unwrap()
        .finalized_setup(&query)
        .unwrap();
    assert_eq!(other, opened);
    let a = advance_setup(&other, &blocks, &mut a, &verifier, current())
        .await
        .unwrap();
    let b = advance_setup(&opened, &blocks, &mut b, &verifier, current())
        .await
        .unwrap();
    assert_eq!(a.progress, b.progress);
    assert!(matches!(b.progress, SetupProgress::Complete(_)));
    let ready = descriptor.check_ready(&opened.observed_channel()).unwrap();
    let service = WorkService::new(
        hellas_channel::test_support::context(),
        endpoint(ready.clone(), b.mounted.unwrap(), signer(Side::B)).unwrap(),
    );
    service.observe_ready(ready.clone()).await.unwrap();
    let endpoint = endpoint(ready.clone(), a.mounted.unwrap(), signer(Side::A)).unwrap();
    let client =
        hellas_channel::test_support::channel::client_service(endpoint, ready.clone()).await;
    Opened {
        service,
        client,
        ready,
    }
}
fn prepared_input() -> hellas_rpc::protocol::invocation::PreparedInvocation {
    hellas_channel::test_support::channel::bundle(0x9e)
}

// ── Transport ─────────────────────────────────────────────────────────

fn session() -> TransportContext {
    TransportContext {
        open_exporter: Some([0x5e; 32]),
        ..TransportContext::default()
    }
}

fn transport_pair() -> (MuxTransport, MuxTransport) {
    hellas_channel::test_support::transport::transport_pair_with_context(session(), session())
}

async fn run_one_paid_job(opened: &mut Opened) -> u64 {
    let backend = AnsweringBackend::new();
    let provider_calls = Arc::clone(&backend.calls);
    let proposal = JobProposal {
        prepared_input: prepared_input(),
    };

    let (transport, server) = transport_pair();
    let serving = serve(server, opened.service.clone());
    let work_id = propose_work(
        transport,
        &mut opened.client,
        &proposal,
        &hellas_channel::test_support::channel::program_content().await,
        &Default::default(),
        None,
    )
    .await
    .expect("the provider accepts the proposed job");
    serving.abort();

    assert_eq!(
        provider_calls.load(Ordering::SeqCst),
        0,
        "acceptance runs no backend",
    );

    let outcome = run_accepted_work(&opened.service, &opened.ready, &backend, work_id, None).await;
    assert!(
        matches!(outcome, Ok(RunOutcome::Completed { .. })),
        "the accepted job completes: {outcome:?}",
    );
    assert_eq!(
        provider_calls.load(Ordering::SeqCst),
        1,
        "the provider invoked its backend exactly once",
    );

    // Nothing is payable yet: the client has not collected the
    // authenticated answer.
    let too_early = opened
        .client
        .client()
        .await
        .unwrap()
        .pay(work_id, current())
        .await;
    assert!(
        matches!(too_early, Err(PaymentError::NotPayable { .. })),
        "a job the client has not collected is not payable: {too_early:?}",
    );

    let (transport, server) = transport_pair();
    let serving = serve(server, opened.service.clone());
    let collected = collect_result(transport, &mut opened.client, &opened.ready, work_id).await;
    serving.abort();
    let Ok(CollectResultOutcome::Collected(CollectedResult { result, transcript })) = collected
    else {
        panic!("the delivered answer is authenticated: {collected:?}");
    };
    assert_eq!(result.work_id, work_id);
    assert!(!transcript.is_empty());

    // The payment is signed only after the client records its own result check.
    opened
        .client
        .client()
        .await
        .unwrap()
        .verified(work_id, &proposal.prepared_input)
        .await
        .expect("the client records its result check");
    let (transport, server) = transport_pair();
    let serving = serve(server, opened.service.clone());
    let credited = pay_for_result(transport, &mut opened.client, work_id).await;
    serving.abort();
    let Ok(credited) = credited else {
        panic!("the collected answer is paid for: {credited:?}");
    };
    assert_eq!(credited, PRICE, "one job, at its authorized price");
    assert_eq!(
        opened
            .service
            .with_state(|state| state.banked_cumulative(Side::A))
            .await
            .expect("the endpoint is reachable"),
        PRICE,
        "the provider holds a certificate for exactly the job price",
    );
    // Still one, after a delivery and a payment: the answer came out of
    // the provider's spool, not out of a second run.
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
    credited
}

#[test]
fn paid_job_settles_at_the_durable_certificate_on_both_full_nodes() {
    for opener in Side::ALL {
        run_qmdb(move |runtime| async move {
            let owners = vec![
                GenesisOwner {
                    kind: OwnerKind::Native,
                    secret_scalar: [0x21; 32],
                    balance: 100,
                },
                GenesisOwner {
                    kind: OwnerKind::Native,
                    secret_scalar: [0x22; 32],
                    balance: 12,
                },
            ];
            let context = runtime.child("proposer_clock");
            let mut devnet = Devnet::start(
                runtime,
                DevnetConfig {
                    name: "paid_job",
                    owners,
                    full_nodes: 2,
                },
            )
            .await;
            devnet.seal().await;
            let (setup, descriptor) = offer(devnet.allocations());
            let roots = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
            let mut opened = open_channel(&mut devnet, &setup, &descriptor, &roots).await;
            assert_eq!(run_one_paid_job(&mut opened).await, PRICE);
            let worker_blocks = WorkBlocks::new(devnet.light_client(0));
            let payer_blocks = WorkBlocks::new(devnet.light_client(1));
            let read = snapshot(&devnet, 0, &setup).await;
            if opener == Side::B {
                opened.service.prepare_close().await.unwrap();
                assert!(matches!(
                    advance_paid_work_clock(&opened.service, &read, &worker_blocks)
                        .await
                        .unwrap(),
                    CloseProgress::Submitted {
                        outcome: crate::SubmitTxOutcome::Enqueued,
                        ..
                    }
                ));
            } else {
                // The payer claims zero. Its signed certificate is durable on the worker.
                let terms = Terms::channel(*setup.terms());
                let validity = Validity {
                    from: read.block().height,
                    through: read.block().height + 2,
                };
                let auth = PartyAuth::owner(signer(opener).sign(start_digest(
                    TEST_NETWORK,
                    setup.edge(),
                    terms.hash(),
                    opener,
                    0,
                    None,
                    validity,
                )));
                let action = ChannelAction::Start {
                    opener,
                    own: 0,
                    owed: None,
                    validity,
                    auth,
                };
                assert_eq!(
                    payer_blocks
                        .submit(Tx::move_action(Move {
                            edge: setup.edge(),
                            terms,
                            action
                        }))
                        .await
                        .unwrap(),
                    crate::SubmitTxOutcome::Enqueued
                );
            }
            // A proposer clock ahead of both watchers does not delay defense.
            let future = hellas_auth::authority::UnixMillis::from(context.current()).0
                + hellas_kernel::MAX_BLOCK_TIME_LEAD_MS / 2;
            let started = devnet.seal_at(future).await;
            assert_eq!(started.timestamp(), future);
            let remote = crate::client::RemoteLightClient::connect(
                devnet.light_client_url(0),
                devnet.proof_verifier(),
            )
            .await
            .unwrap();
            let read = remote
                .work_channel_snapshot(WorkChannelQuery {
                    edge: setup.edge(),
                    funding: BTreeSet::new(),
                })
                .await
                .unwrap()
                .unwrap()
                .into_inner();
            // A verified proof carries its block's signed timestamp.
            assert_eq!(read.certified_at_ms(), started.timestamp());
            let contest = read.record().unwrap();
            assert_eq!(contest.lanes[0], if opener == Side::B { PRICE } else { 0 });
            if opener == Side::A {
                advance_paid_work_clock(&opened.service, &read, &worker_blocks)
                    .await
                    .unwrap();
            } else {
                let other = snapshot(&devnet, 1, &setup).await;
                opened
                    .client
                    .observer()
                    .drive()
                    .unwrap()
                    .advance_close(&other.observed_channel(), &payer_blocks)
                    .await
                    .unwrap();
            }
            devnet.seal().await;
            let mut answered = snapshot(&devnet, 0, &setup).await;
            assert_eq!(answered.record().unwrap().lanes, [PRICE, 0]);
            assert!(answered.record().unwrap().spoke[opener.other().index()]);
            let timing = setup.terms().timing;
            let maturity = contest.start_height + timing.response.max(timing.evidence);
            while answered.block().height < maturity {
                assert!(matches!(
                    advance_paid_work_clock(&opened.service, &answered, &worker_blocks)
                        .await
                        .unwrap(),
                    CloseProgress::Opened { .. }
                ));
                devnet.seal().await;
                answered = snapshot(&devnet, 0, &setup).await;
            }
            assert!(matches!(
                advance_paid_work_clock(&opened.service, &answered, &worker_blocks)
                    .await
                    .unwrap(),
                CloseProgress::ContestedSubmitted {
                    outcome: crate::SubmitTxOutcome::Enqueued,
                    ..
                }
            ));
            devnet.seal().await;
            let close_height = maturity + 1;
            let (a, b) = if opener == Side::A {
                (87, 25)
            } else {
                (90, 22)
            };
            for node in 0..2 {
                let closed = snapshot(&devnet, node, &setup).await;
                assert!(closed.edge().is_none() && closed.record().is_none());
                for (side, value) in [(Side::A, a), (Side::B, b)] {
                    let owner = signer(side).party_key();
                    let coin = Payout::new(owner, value).id(setup.edge(), side.index());
                    let coins = devnet.coins(node, owner.into(), [coin]).await;
                    assert_eq!(coins.len(), 1);
                    assert_eq!(coins[0].0, coin);
                    assert_eq!(coins[0].1.value, value);
                    assert_eq!(coins[0].1.delegation, hellas_kernel::CoinDelegation::None);
                }
            }
            // The payer last read the edge live before the close. Its journal
            // bounds the walk to the blocks it missed; with the tip moved on,
            // each wake resumes at the last authenticated parent, on either node.
            for _ in 0..32 {
                devnet.seal().await;
            }
            let payer = opened.client.observer();
            let mut history = None;
            let mut node = 0;
            let recovered = loop {
                let source = devnet.light_client(node);
                let mut read = snapshot(&devnet, node, &setup).await;
                let consumed = payer
                    .observe_absence(setup.edge(), &read.observed_channel())
                    .await
                    .unwrap();
                assert!(consumed.live_height < close_height);
                let step = read
                    .recover_close(
                        &consumed,
                        &mut history,
                        &source,
                        &context,
                        context.current() + hellas_channel::work::OBSERVATION_SETUP_POLL,
                    )
                    .await
                    .unwrap();
                if step == CloseRecovery::Recovered {
                    payer
                        .drive()
                        .unwrap()
                        .advance_close(&read.observed_channel(), &payer_blocks)
                        .await
                        .unwrap();
                    let Some(Settlement::Verified(evidence)) = read.observed_channel().settlement
                    else {
                        panic!("a recovered read carries its verified Close");
                    };
                    break evidence.clone();
                }
                assert_eq!(step, CloseRecovery::Walking);
                node = 1 - node;
            };
            assert_eq!(recovered.height, close_height);
            assert_eq!(recovered.lanes, [PRICE, 0]);
            assert_eq!(
                recovered.payouts,
                [
                    Payout::new(signer(Side::A).party_key(), a),
                    Payout::new(signer(Side::B).party_key(), b)
                ]
            );
            let outcomes = payer
                .with_state(|state| {
                    (
                        state.settlement().cloned(),
                        state
                            .terminals()
                            .filter_map(|job| match &job.outcome {
                                TerminalOutcome::Certified { settlement, .. } => Some(*settlement),
                                _ => None,
                            })
                            .collect::<Vec<_>>(),
                    )
                })
                .await
                .unwrap();
            assert_eq!(outcomes.0.as_ref(), Some(&recovered));
            assert_eq!(
                outcomes.1,
                [Some(ReceiptSettlement::Paid { amount: PRICE })]
            );
            devnet.shutdown().await;
        });
    }
}

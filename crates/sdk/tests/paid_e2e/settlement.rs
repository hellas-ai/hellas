use super::*;
use commonware_cryptography::{Hasher as _, Sha256};
use hellas_channel::model::{bundle::SetupId, work::PaidChannel};
use hellas_private::Durability::Crash;
use hellas_private::StoreLocation;
use hellas_sdk::{
    client_owner::ClientOwner,
    paid_client::{
        FinalizedChannelSettlement, PaidWorkResult, SessionOpenMode, finalized_channel_settlement,
        settle_channel,
    },
};

async fn read_receipt(
    options: &PaidWorkOptions,
    setup: SetupId,
    owner: &ClientOwner,
) -> Option<FinalizedChannelSettlement> {
    finalized_channel_settlement(options, setup, owner.principal(), owner.delegate())
        .await
        .unwrap()
}

async fn settle(
    net: &mut Devnet,
    options: &PaidWorkOptions,
    setup: SetupId,
    owner: &ClientOwner,
) -> FinalizedChannelSettlement {
    sealing_while(
        net,
        Duration::from_millis(100),
        settle_channel(options, setup, owner.principal(), &client_settlement()),
    )
    .await
    .unwrap()
}

// Drop the request after broadcast and inspect the signed intent before any retry.
async fn interrupt_close(
    relays: &remote::Relays,
    options: &PaidWorkOptions,
    setup: SetupId,
    owner: &ClientOwner,
    channel: PaidChannel,
) {
    let signer = client_settlement();
    tokio::select! {
        result = settle_channel(options, setup, owner.principal(), &signer) =>
            panic!("settlement ended before its cancellation: {result:?}"),
        () = relays.source.close_submitted.notified() => {}
    }
    let state = hellas_channel::work_store::ChannelStore::inspect_facts(
        &options.journal_root(),
        channel,
        hellas_kernel::Side::A,
        &hellas_kernel::Secp256k1Verifier::new(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(state.close_prepared().is_some());
}

pub(super) async fn leave_funded_channel(case: &mut PaidScenario) -> (SetupId, PaidChannel) {
    let open = open_case(case, SessionOpenMode::Any);
    let mut session = include_submissions(&mut case.devnet, open).await.unwrap();
    let old = session.setup_id();
    let channel = session.descriptor().channel().clone();
    session.shutdown().await;
    (old, channel)
}

// Isolate proof-read counts from any queued execution RPCs after the provider stops.
async fn reset_relays(devnet: &Devnet, relays: &mut remote::Relays, options: &mut PaidWorkOptions) {
    relays.shutdown().await;
    *relays = remote::Relays::start(devnet).await;
    options.config.chain = options
        .config
        .chain
        .clone()
        .with_validators(relays.urls.clone())
        .unwrap();
}

fn assert_proof_read(relays: &remote::Relays) {
    assert!(
        relays.proof_attempts() > 0,
        "settlement reads the channel by proof"
    );
}

async fn run_paid_job(case: &mut PaidScenario) -> (PaidWorkSession, PaidWorkResult) {
    let open = open_case(case, SessionOpenMode::Any);
    let mut session = sealing_while(&mut case.devnet, Duration::from_millis(100), open)
        .await
        .unwrap();
    // Only the heartbeat may advance the chain during the proposal.
    let result = run_job(case, &mut session).await;
    (session, result)
}

async fn run_job(case: &PaidScenario, session: &mut PaidWorkSession) -> PaidWorkResult {
    let result = session
        .run_for_test(case.prepared_input.clone(), &empty_content(), None)
        .await
        .unwrap();
    assert_eq!(result.credited_cumulative, PRICE);
    result
}

#[test]
fn payer_daemon_discharges_without_a_configured_provider_route() {
    use hellas_gateway::WorkExecutionBackend as _;
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let options = payer_daemon_options(&case).await;
            let (setup, channel) = leave_funded_channel(&mut case).await;
            drop(case.owner);
            case.endpoint.close().await;
            case.provider.shutdown().await.unwrap();
            case.devnet
                .seal_through(channel.payment_terms().horizon.get())
                .await;

            // Persist only validator addresses. No provider or client session
            // can drive settlement, and no settlement API runs in this test.
            options.chain.persist().unwrap();
            let mut wallet = buyer_wallet(&options.chain).await;
            let before = case.relays.accepted();
            let core = hellas_sdk::daemon::Core::restore(options, None)
                .await
                .unwrap();
            assert!(core.execution().backends().is_empty());
            sealing_while(&mut case.devnet, Duration::from_millis(100), async {
                let clock = hellas_channel::test_support::context();
                let deadline = clock.current() + Duration::from_secs(60);
                loop {
                    #[expect(clippy::disallowed_methods, reason = "observe discharge without triggering wallet recovery")]
                    let closed = sqlx::query_scalar::<_, bool>(
                        "SELECT d.closed IS NOT NULL AND r.state = 'Closed'
                         AND NOT EXISTS (SELECT 1 FROM coin_claim WHERE reservation_id = r.id)
                         FROM duty d JOIN reservation r ON d.reservation_id = r.id WHERE d.setup = ?",
                    )
                    .bind(setup.as_bytes().as_slice())
                    .fetch_one(&mut wallet)
                    .await
                    .unwrap();
                    if closed {
                        break;
                    }
                    assert!(clock.current() < deadline, "unrouted observer never discharged funding");
                    clock.sleep(Duration::from_millis(100)).await;
                }
            }).await;
            assert!(case.relays.accepted() > before);
            core.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

#[test]
fn payer_daemon_restarts_past_horizon_and_releases_a_silent_providers_channel() {
    use futures::TryStreamExt as _;
    use hellas_gateway::WorkExecutionBackend as _;
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let options = payer_daemon_options(&case).await;
            let (old, channel) = leave_funded_channel(&mut case).await;
            drop(case.owner);
            case.provider.shutdown().await.unwrap();
            case.devnet
                .seal_through(channel.payment_terms().horizon.get())
                .await;
            // Reserve the returning provider's real transport without serving its RPCs.
            let transport = bind_paid_endpoint(case.identity.transport_key())
                .await
                .unwrap();
            let socket = transport
                .bound_sockets()
                .into_iter()
                .find(|addr| addr.is_ipv4())
                .unwrap();
            let address =
                std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, socket.port()));
            let document = serde_json::from_value(serde_json::json!({
                "backends": {"buyer": {"kind": "paid", "max_in_flight": 1,
                    "max_price": PRICE, "provider": case.options.provider.to_string(),
                    "addresses": [address],
                    "acceptance": {"max_deposit": CLIENT_DEPOSIT, "min_response_wait_ms": 1}}}
            }))
            .unwrap();
            let core = hellas_sdk::daemon::Core::open(options, document)
                .await
                .unwrap();
            let gateway = core.execution();
            let (mut closing, mut events) = gateway.jobs.watch(|_| gateway.backends()[0].down);
            sealing_while(&mut case.devnet, Duration::from_millis(100), async {
                loop {
                    if let hellas_gateway::jobs::Event::Backend { id, down, .. } =
                        events.recv().await.unwrap()
                        && id == "buyer"
                    {
                        if closing && !down {
                            break;
                        }
                        closing |= down;
                    }
                }
            })
            .await;
            assert!(!gateway.backends()[0].down);
            let chain = hellas_chain::WorkBlocks::new(case.devnet.validator_light_client(0));
            let read = chain
                .work_channel_snapshot(hellas_chain::WorkChannelQuery {
                    edge: channel.edge(),
                    funding: Default::default(),
                })
                .await
                .unwrap()
                .unwrap();
            assert!(
                read.edge().is_none(),
                "the observer released the route after certified consumption"
            );

            let (provider, _, _) = start_provider_for(
                case.root.path(),
                case.provider_config,
                &case.identity,
                None,
                Some(transport),
            )
            .await;
            let job = gateway
                .jobs
                .admit(&hellas_gateway::jobs::Request {
                    origin: hellas_gateway::jobs::Origin::Local,
                    method: "POST".into(),
                    path: "/v1/responses".into(),
                })
                .unwrap();
            let result = gateway
                .fetch(
                    "buyer",
                    job,
                    hellas_gateway::WorkFetchRequest {
                        service: "openai".into(),
                        method: "responses".into(),
                        body: BODY.to_vec(),
                    },
                )
                .unwrap();
            let _response = include_submissions(&mut case.devnet, result.try_collect::<Vec<_>>())
                .await
                .unwrap();
            let found = hellas_channel::work_store::discover_setups(
                &case.options.journal_root(),
                case.options.config.network(),
            )
            .await
            .unwrap();
            assert!(found.setups.iter().any(|entry| entry.setup_id != old));
            core.shutdown().await.unwrap();
            provider.shutdown().await.unwrap();
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

/// An operator closes a channel from the provider side. The provider signs
/// the Start and, once both windows pass, the contested Close; the payer only
/// observes, and the close pays the provider for its job.
#[test]
fn an_operator_closes_a_paid_channel_from_the_provider_side() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let (mut session, result) = run_paid_job(&mut case).await;
            let setup_id = session.setup_id();
            session.shutdown().await;
            drop(session);
            assert!(case.provider.close_channel(result.channel_id).await);
            assert!(
                !case
                    .provider
                    .close_channel(hellas_auth::Digest::from([7; 32]))
                    .await,
                "an unknown channel is refused"
            );
            // Observing never signs or submits, so only the provider closes.
            let receipt = sealing_while(&mut case.devnet, Duration::from_millis(100), async {
                loop {
                    if let Some(receipt) = read_receipt(&case.options, setup_id, &case.owner).await
                    {
                        break receipt;
                    }
                    hellas_channel::test_support::context()
                        .sleep(Duration::from_millis(200))
                        .await;
                }
            })
            .await;
            assert_eq!(receipt.channel, result.channel_id);
            assert_eq!(receipt.provider_payout, PRICE);
            assert_eq!(receipt.client_returned, CLIENT_FUNDING - PRICE);
            case.provider.shutdown().await.unwrap();
            case.devnet.shutdown().await;
        })
    });
}

#[test]
fn paid_settlement_finishes_after_full_provider_shutdown() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let (mut session, result) = run_paid_job(&mut case).await;
            let setup_id = session.setup_id();
            session.shutdown().await;
            drop(session);
            use hellas_sdk::paid_client::retained_settlement_channels as list;
            let root = case.options.journal_root();
            let network = case.options.config.network();
            let provider = case.options.provider;
            let owner = case.owner.principal();
            let delegate = case.owner.delegate();
            let discovered = list(&root, network, provider, owner, delegate)
                .await
                .unwrap();
            assert_eq!(discovered.len(), 1);
            assert_eq!(discovered[0].setup_id, setup_id);
            assert_eq!(discovered[0].channel, result.channel_id);
            assert_eq!(discovered[0].price, PRICE);
            assert_eq!(discovered[0].assurance, Assurance::ProducerSigned);

            let missing = StoreLocation::for_test(&case.root.path().join("no-journals"));
            assert!(
                list(&missing, network, provider, owner, delegate)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let corrupt = StoreLocation::for_test(&case.root.path().join("corrupt"));
            std::fs::create_dir_all(&corrupt).unwrap();
            std::fs::write(corrupt.join("paid.sqlite"), b"corrupt database").unwrap();
            let other = other_provider(&case.options).provider;
            let wrong_network = hellas_kernel::NetworkId::new("wrong-network").unwrap();
            for (root, network, provider, owner, delegate) in [
                (&root, network, provider, ROOT.principal(), delegate),
                (
                    &root,
                    network,
                    provider,
                    owner,
                    provider_settlement().party_key(),
                ),
                (&root, network, other, owner, delegate),
                (&root, wrong_network, provider, owner, delegate),
                (&corrupt, network, provider, owner, delegate),
            ] {
                assert!(
                    list(root, network, provider, owner, delegate)
                        .await
                        .is_err()
                );
            }
            case.provider.shutdown().await.unwrap();
            reset_relays(&case.devnet, &mut case.relays, &mut case.options).await;
            case.relays
                .source
                .forged
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert!(
                settle_channel(
                    &case.options,
                    setup_id,
                    case.owner.principal(),
                    &client_settlement()
                )
                .await
                .is_err(),
                "unverified finalized RPC content cannot establish contest state"
            );
            case.relays
                .source
                .forged
                .store(false, std::sync::atomic::Ordering::SeqCst);

            // `sealing_while` bounds a hang; how long settlement takes under
            // load is not the property.
            let receipt = settle(&mut case.devnet, &case.options, setup_id, &case.owner).await;
            assert_eq!(receipt.provider_payout, PRICE);
            assert_proof_read(&case.relays);
            assert_eq!(
                read_receipt(&case.options, setup_id, &case.owner).await,
                Some(receipt),
            );
            case.relays.block_proofs(false);
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

/// Application budgets gate the actual owner funding, not quote discovery or
/// reopening a channel that has already been funded.
#[test]
fn empty_channel_settlement_recovers_exact_return_and_rejects_wrong_identity() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let job = tracked::job();
            let gate = Arc::new(tracked::RetryFunding::default());
            use hellas_channel::model::acceptance::TermsRefusal;
            use hellas_sdk::client_owner::ClientOwnerError;
            assert_err!(
                case.open_job(&job, CLIENT_FUNDING - 1, gate.clone()).await,
                PaidClientError::TermsRefused(TermsRefusal::Funding { .. })
            );
            assert!(gate.amounts.lock().unwrap().is_empty());
            assert_err!(
                case.open_job(&job, CLIENT_FUNDING, gate.clone()).await,
                PaidClientError::Owner(ClientOwnerError::Record("application funding denied"))
            );
            assert_eq!(*gate.amounts.lock().unwrap(), vec![CLIENT_FUNDING]);
            assert!(case.approvals.0.lock().unwrap().is_empty());
            // A crash after target binding cannot authorize fresh funding on reopen.
            let path = engine::Stored::paid(
                &case.options.config.chain,
                case.options.provider,
                case.owner.principal(),
                &job,
                [1; 16],
            );
            let mut attempt = path.open().await.unwrap();
            attempt
                .bind_target(engine::ExecutionTarget {
                    network: case.options.config.network(),
                    provider: case.options.provider,
                })
                .await
                .unwrap();
            drop(attempt);
            let mut attempt = path.reopen().await.unwrap();
            assert!(
                case.tracked(
                    &mut attempt,
                    &job,
                    capped(&case.options, CLIENT_FUNDING),
                    Some(gate.clone())
                )
                .await
                .is_err()
            );
            assert_eq!(*gate.amounts.lock().unwrap(), vec![CLIENT_FUNDING]);
            assert!(case.approvals.0.lock().unwrap().is_empty());
            drop(attempt);
            gate.allow.store(true, std::sync::atomic::Ordering::SeqCst);
            // The validator takes the split, but the relay never acknowledges
            // submission. Lose that connection and retry after inclusion.
            let (sent, enqueued) = tokio::sync::oneshot::channel();
            *case.relays.source.lose_funding_reply.lock().unwrap() = Some(sent);
            tokio::select! {
                result = case.open_job(&job, CLIENT_FUNDING + 100, gate.clone()) => panic!("open ended before the lost reply: {:?}", result.err()),
                Ok(()) = enqueued => case.relays.disconnect(),
            }
            assert!(case.devnet.has_pending_transactions().await);
            let mut wallet = buyer_wallet(case.owner.chain()).await;
            #[expect(
                clippy::disallowed_methods,
                reason = "inspect the exact durable split before retry"
            )]
            let signed = sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT signed FROM reservation WHERE state = 'Pending'",
            )
            .fetch_one(&mut wallet)
            .await
            .unwrap();
            case.devnet.seal().await;
            let open = case.open_job(&job, CLIENT_FUNDING + 100, gate.clone());
            let mut session = sealing_while(&mut case.devnet, Duration::from_millis(100), open)
                .await
                .unwrap();
            let included = client_reshapes(&case.devnet).await;
            assert_eq!(included.len(), 1);
            assert_eq!(
                signed,
                hellas_channel::model::work::encode_kernel(&included[0])
            );
            assert_eq!(
                *gate.amounts.lock().unwrap(),
                vec![CLIENT_FUNDING, CLIENT_FUNDING]
            );
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            let setup_id = session.setup_id();
            let channel = session.descriptor().channel().clone();
            session.shutdown().await;
            drop(session);
            // Select another authenticated chain under the same home, then
            // return to the funded one. Its retained journal must be found
            // only after selecting A again.
            let a_chain = case.options.config.chain.clone();
            let a_journals = case.options.journal_root();
            case.options.config.chain = alternate_chain(&a_chain);
            assert_ne!(case.options.journal_root(), a_journals);
            let mut cross_chain_attempt = path.reopen().await.unwrap();
            assert!(matches!(
                case.tracked(&mut cross_chain_attempt, &job, case.options.clone(), None)
                    .await,
                Err(engine::ExecutionError::Identity)
            ));
            drop(cross_chain_attempt);
            let recover_funding = async |options: &PaidWorkOptions| {
                hellas_sdk::paid_client::recover_funding_channels(options, &case.owner).await
            };
            assert_err!(
                recover_funding(&case.options).await,
                PaidClientError::InputMismatch(_)
            );
            case.options.config.chain = a_chain;
            let associations = recover_funding(&case.options).await.unwrap();
            assert_eq!(associations.len(), 1);
            assert_eq!(associations[0].reservation, [0x41; 16]);
            assert_eq!(associations[0].setup_id, setup_id);
            assert_eq!(associations[0].funding_value, CLIENT_FUNDING);
            assert!(
                read_receipt(&case.options, setup_id, &case.owner)
                    .await
                    .is_none(),
                "open funding cannot be recycled"
            );
            // Two reservation IDs naming the same signed funding coin must never
            // become two budget returns. Corrupt amounts must fail signature/output
            // validation rather than matching by a nearby quote.
            #[expect(
                clippy::disallowed_methods,
                reason = "attempt a duplicate insertion outside the wallet API"
            )]
            let duplicate = sqlx::query(
                "INSERT INTO reservation
                    (id, app, provider, requested, approved, coin, inputs, delegation,
                     change_value, floor_height, floor_payload, signed, state)
                 SELECT randomblob(16), ?, provider, requested, approved, coin, inputs,
                        delegation, change_value, floor_height, floor_payload, signed, state
                 FROM reservation",
            )
            .bind(&[8u8; 16][..])
            .execute(&mut wallet)
            .await
            .unwrap_err();
            assert!(duplicate.as_database_error().unwrap().is_unique_violation());
            for amount in [CLIENT_FUNDING + 1, CLIENT_FUNDING] {
                let value = amount.to_be_bytes();
                #[expect(
                    clippy::disallowed_methods,
                    reason = "inject and undo test-only corruption"
                )]
                let updated = sqlx::query(
                    "UPDATE reservation SET requested = ?1, approved = ?1 WHERE app = ?2",
                )
                .bind(value.as_slice())
                .bind(associations[0].reservation.as_slice())
                .execute(&mut wallet)
                .await
                .unwrap();
                assert_eq!(updated.rows_affected(), 1);
                if amount != CLIENT_FUNDING {
                    assert!(recover_funding(&case.options).await.is_err());
                }
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "verify the stored state independently of the wallet reader"
            )]
            let funding_state = async |wallet: &mut sqlx::SqliteConnection| {
                sqlx::query_scalar::<_, String>(
                    "SELECT state FROM reservation WHERE signed IS NOT NULL",
                )
                .fetch_one(wallet)
                .await
                .unwrap()
            };
            assert_eq!(funding_state(&mut wallet).await, "Offered");
            assert_eq!(recover_funding(&case.options).await.unwrap(), associations);
            gate.allow.store(false, std::sync::atomic::Ordering::SeqCst);
            let mut retained = case.open_job(&job, 0, gate.clone()).await.unwrap();
            assert_eq!(retained.setup_id(), setup_id);
            assert_eq!(
                *gate.amounts.lock().unwrap(),
                vec![CLIENT_FUNDING, CLIENT_FUNDING]
            );
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            assert!(matches!(
                recover_funding(&case.options).await,
                Err(PaidClientError::JournalBusy { .. })
            ));
            assert_eq!(funding_state(&mut wallet).await, "Offered");
            retained.shutdown().await;
            drop(retained);
            // Keep the completed setup and remove only its mounted accounting.
            let chain = case.owner.chain();
            let identity = hellas_sdk::identity::create_for_test(
                &chain.home().join("identity"),
                client_producer(),
            );
            let config = hellas_sdk::node::NodeConfig::from_identity(
                &identity,
                Some(&FRIEND.passkey()),
                chain.home(),
                chain,
                hellas_channel::test_support::context(),
            )
            .unwrap();
            let node = hellas_sdk::node::Node::open(config).await.unwrap();
            let scopes = [Some(case.options.provider), None];
            for scope in scopes {
                let listed = node.retained_channels(scope).await.unwrap();
                assert_eq!(listed.len(), 1);
                assert_eq!(listed[0].channel_id(), channel.id());
            }
            let root = case.options.journal_root();
            hellas_channel::test_support::alter_paid_facts(
                &root,
                "CREATE TABLE saved_book AS SELECT * FROM paid_book;
                 CREATE TABLE saved_lane AS SELECT * FROM paid_lane;
                 DELETE FROM paid_lane; DELETE FROM paid_book;",
            )
            .await;
            for scope in scopes {
                assert!(matches!(
                    node.retained_channels(scope).await,
                    Err(hellas_sdk::node::Error::Paid(error))
                        if matches!(
                            *error,
                            PaidClientError::MissingState("funded channel book")
                        )
                ));
            }
            node.shutdown().await.unwrap();
            assert!(
                settle_channel(
                    &case.options,
                    setup_id,
                    case.owner.principal(),
                    &client_settlement(),
                )
                .await
                .is_err()
            );
            assert!(
                hellas_channel::work_store::scan_initialized_channels(
                    &root,
                    channel.network(),
                    hellas_kernel::Side::A
                )
                .await
                .unwrap()
                .is_empty(),
                "settlement never creates replacement accounting"
            );
            hellas_channel::test_support::alter_paid_facts(
                &root,
                "INSERT INTO paid_book SELECT * FROM saved_book;
                 INSERT INTO paid_lane SELECT * FROM saved_lane;
                 DROP TABLE saved_lane; DROP TABLE saved_book;",
            )
            .await;
            for (principal, key) in [
                (ROOT.principal(), client_settlement()),
                (case.owner.principal(), provider_settlement()),
            ] {
                assert!(
                    settle_channel(&case.options, setup_id, principal, &key)
                        .await
                        .is_err()
                );
            }
            case.provider.shutdown().await.unwrap();
            reset_relays(&case.devnet, &mut case.relays, &mut case.options).await;
            interrupt_close(
                &case.relays,
                &case.options,
                setup_id,
                &case.owner,
                channel.clone(),
            )
            .await;
            let closed = settle(&mut case.devnet, &case.options, setup_id, &case.owner).await;
            assert_eq!(closed.client_returned, CLIENT_FUNDING);
            assert_eq!(closed.provider_payout, 0);
            assert_proof_read(&case.relays);
            let receipt = read_receipt(&case.options, setup_id, &case.owner)
                .await
                .expect("finalized empty channel return");
            assert_eq!(receipt.funding_value, CLIENT_FUNDING);
            assert_eq!(receipt.client_returned, CLIENT_FUNDING);
            assert_eq!(receipt.provider_payout, 0);
            // A channel journal another handle holds is never read as "not
            // settled". Recovery, which no session may overlap, names it. A
            // verified and already discharged duty cannot be reopened while
            // another process owns its settled accounting.
            let mut held = hellas_channel::work_store::ChannelStore::recover(
                &case.options.journal_root(),
                channel.clone(),
                hellas_kernel::Side::A,
                case.options.content.clone(),
                &hellas_kernel::Secp256k1Verifier::new(),
            )
            .await
            .unwrap()
            .unwrap();
            let key = hellas_channel::work_store::ChannelStore::journal_key(&channel);
            let lock = root.join(format!("channel-{}.lock", hex::encode(key)));
            assert_err!(recover_funding(&case.options).await, PaidClientError::JournalBusy {path} if path == lock);
            let reopen = || {
                open_session(
                    &case.options,
                    &case.endpoint,
                    case.owner.clone(),
                    SessionOpenMode::Retained,
                )
            };
            assert_err!(reopen().await, PaidClientError::NoRetainedChannel);
            // The preceding explicit close was verified and committed before
            // this competing mount. Busy recovery may not undo that decision.
            assert_eq!(funding_state(&mut wallet).await, "Closed");
            held.close().await.unwrap();
            drop(held);
            // Simulate a stop after committing the verified receipt and
            // before discharging the wallet. The validators have pruned the
            // close. A repeat call must repair both tables without a dial.
            #[expect(
                clippy::disallowed_methods,
                reason = "restore the wallet's pre-discharge state"
            )]
            sqlx::raw_sql(
                "UPDATE duty SET closed = NULL;
                 UPDATE reservation SET state = 'Offered';
                 INSERT INTO coin_claim (coin, reservation_id)
                    SELECT inputs, id FROM reservation UNION ALL SELECT coin, id FROM reservation;",
            )
            .execute(&mut wallet)
            .await
            .unwrap();
            case.relays
                .source
                .archive_pruned
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert!(
                case.relays
                    .source
                    .get_finalized_block(hellas_chain::FinalizedBlockQuery::Height(receipt.height))
                    .await
                    .unwrap()
                    .is_none()
            );
            let connections = case.relays.accepted();
            assert_eq!(
                settle_channel(
                    &case.options,
                    setup_id,
                    case.owner.principal(),
                    &client_settlement(),
                )
                .await
                .unwrap(),
                receipt
            );
            assert_eq!(funding_state(&mut wallet).await, "Closed");
            case.relays.block_tips(true);
            assert_eq!(
                read_receipt(&case.options, setup_id, &case.owner).await,
                Some(receipt.clone())
            );
            assert_eq!(case.relays.accepted(), connections);
            // A verified close supplies the wallet floor. Ordinary opens must
            // skip the discharged setup even while inspection holds its writer.
            let mut held_setup = hellas_channel::work_store::SetupStore::open_existing(
                &root,
                case.options.config.network(),
                setup_id,
                hellas_kernel::Side::A,
                &hellas_kernel::Secp256k1Verifier::new(),
            )
            .await
            .unwrap();
            let opened = reopen().await;
            held_setup.close().await;
            assert_err!(opened, PaidClientError::NoRetainedChannel);
            assert_eq!(funding_state(&mut wallet).await, "Closed");
            #[expect(
                clippy::disallowed_methods,
                reason = "inspect physical claims after settlement"
            )]
            let claims = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM coin_claim")
                .fetch_one(&mut wallet)
                .await
                .unwrap();
            assert_eq!(
                claims, 0,
                "a verified close discharges the wallet's live claims"
            );
            case.relays.block_tips(false);
            assert_eq!(
                recover_funding(&case.options).await.unwrap(),
                associations,
                "closed channel retains its original funding association"
            );
            assert!(
                recover_funding(&other_provider(&case.options))
                    .await
                    .unwrap()
                    .is_empty()
            );
            let mut wrong_node = case.options.clone();
            wrong_node.provider.node = iroh::SecretKey::generate().public();
            let mut missing = case.options.clone();
            missing.config.chain = hellas_chain::chain_dir::ChainDir::open(
                &StoreLocation::from_home(&case.root.path().join("missing-journals"), Crash),
                &missing.config.chain,
            )
            .unwrap();
            let mut wrong_network = case.options.clone();
            let mut profile = wrong_network.config.chain.to_file();
            let mut genesis = wrong_network.config.chain.genesis().clone();
            genesis.network_id = "wrong-network".into();
            profile.trust.network_id = genesis.network_id.clone();
            profile.genesis_json = serde_json::to_string(&genesis).unwrap();
            profile.trust.genesis_sha256 =
                hex::encode(Sha256::hash(&[profile.genesis_json.as_bytes()]));
            let wrong_profile = hellas_chain::genesis::ChainProfile::custom(profile).unwrap();
            wrong_network.config.chain = hellas_chain::chain_dir::ChainDir::open(
                &StoreLocation::from_home(case.root.path(), Crash),
                &wrong_profile,
            )
            .unwrap();
            let other = other_provider(&case.options);
            let owner = case.owner.principal();
            let delegate = case.owner.delegate();
            let unknown = SetupId::from_bytes([0; 32]);
            for (options, setup, principal, key) in [
                (&case.options, setup_id, ROOT.principal(), delegate),
                (&other, setup_id, owner, delegate),
                (&wrong_node, setup_id, owner, delegate),
                (
                    &case.options,
                    setup_id,
                    owner,
                    provider_settlement().party_key(),
                ),
                (&missing, setup_id, owner, delegate),
                (&wrong_network, setup_id, owner, delegate),
                (&case.options, unknown, owner, delegate),
            ] {
                assert!(
                    finalized_channel_settlement(options, setup, principal, key)
                        .await
                        .is_err()
                );
            }
            assert_eq!(funding_state(&mut wallet).await, "Closed");
            assert_eq!(
                recover_funding(&case.options).await.unwrap(),
                associations,
                "the settled funding association survives cleanup"
            );
            assert_eq!(
                case.approvals.0.lock().unwrap().len(),
                1,
                "metadata recovery never requests another signature"
            );
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

/// Run the public CLI against the same locally simulated paid channel used by
/// the SDK tests. The Nix CLI gate builds and supplies the executable.
#[test]
#[ignore = "requires the CLI executable supplied by the CLI integration gate"]
fn cli_settles_paid_channel_without_provider() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let (mut session, _) = run_paid_job(&mut case).await;
            let channel = session.descriptor().channel().clone();
            let setup_id = session.setup_id();
            session.shutdown().await;
            drop(session);
            let root = case.root.path();
            // The CLI reopens the same wallet and setup index as its SDK buyer.
            let state = case.client_home.clone();
            let (passkey, chain_path) = write_cli_home(&case, &state);
            case.provider.shutdown().await.unwrap();
            reset_relays(&case.devnet, &mut case.relays, &mut case.options).await;
            let (principal, delegate) = (case.owner.principal(), case.owner.delegate());
            interrupt_close(&case.relays, &case.options, setup_id, &case.owner, channel).await;
            // Hand the wallet writer lock to the standalone CLI.
            drop(case.owner);
            let settle = |passkey: &std::path::Path| {
                let mut command = cli_command(&state, Some(passkey), &chain_path);
                command.args([
                    "transact",
                    "--settle",
                    "--provider",
                    &case.options.provider.to_string(),
                    "--timeout",
                    "60s",
                ]);
                for validator in &case.relays.urls {
                    command.arg("--validator").arg(validator);
                }
                command
            };
            let output = sealing_while(
                &mut case.devnet,
                Duration::from_millis(100),
                settle(&passkey).output(),
            )
            .await
            .unwrap();
            assert!(
                output.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                stdout.contains(&format!("provider payout {PRICE}")),
                "{stdout}"
            );
            assert_proof_read(&case.relays);
            // A different owner must not close this channel, even when the
            // journal is present and the provider cannot be contacted.
            let wrong_passkey = root.join("wrong-passkey");
            hellas_private::write_atomically(&wrong_passkey, ".writing", &[0x11; 32]).unwrap();
            let wrong = settle(&wrong_passkey).output().await.unwrap();
            assert!(!wrong.status.success());
            assert!(String::from_utf8_lossy(&wrong.stderr).contains("settlement client identity"));
            let receipt =
                finalized_channel_settlement(&case.options, setup_id, principal, delegate)
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(receipt.provider_payout, PRICE);
            assert_eq!(
                receipt.client_returned + receipt.provider_payout,
                CLIENT_FUNDING
            );
            // Spending a certified payout cannot reopen an already settled channel.
            let chain = case.devnet.validator_light_client(0);
            let client_coin = hellas_kernel::Payout::new(
                CLIENT_OWNER.key().into_kernel(),
                receipt.client_returned,
            )
            .id(receipt.edge, 0);
            let plan = hellas_sdk::coin_owner::OwnerReshape::prepare(
                &chain,
                case.devnet.network(),
                CLIENT_OWNER.key().into_kernel(),
                &[client_coin],
                hellas_kernel::CoinDelegation::None,
                None,
            )
            .await
            .unwrap();
            chain
                .submit_tx(hellas_chain::domain::Transaction::Kernel(
                    plan.clone()
                        .authorize(CLIENT_OWNER.authorize(plan.payload_hash()))
                        .unwrap(),
                ))
                .await
                .unwrap();
            case.devnet.seal().await;
            assert!(
                chain
                    .get_objects(vec![hellas_chain::domain::ObjectKey::Coin(client_coin)])
                    .await
                    .unwrap()
                    .unwrap()
                    .coin(client_coin)
                    .unwrap()
                    .is_none()
            );
            let repeated = settle(&passkey).output().await.unwrap();
            assert!(
                repeated.status.success(),
                "{}",
                String::from_utf8_lossy(&repeated.stderr)
            );
            assert!(String::from_utf8_lossy(&repeated.stdout).contains("settled 0 channels"));
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

/// The response is finalized while the settlement client is absent. Recovery
/// must use its increased cumulative, omission penalty and contest commitment.
#[test]
fn settlement_replays_a_finalized_response_after_full_provider_shutdown() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let (mut session, _) = run_paid_job(&mut case).await;
            let certificate = session
                .with_state(|state| state.banked_certificate(hellas_kernel::Side::A))
                .await
                .unwrap()
                .unwrap();
            let channel = session.descriptor().channel().clone();
            let setup_id = session.setup_id();
            session.shutdown().await;
            drop(session);
            case.provider.shutdown().await.unwrap();
            reset_relays(&case.devnet, &mut case.relays, &mut case.options).await;

            // A client-signed understatement is answered by the certificate actually
            // earned above. Both moves pass through the real consensus kernel.
            let start = signed_start(
                &channel,
                hellas_kernel::Side::A,
                case.devnet.height(),
                None,
                &client_settlement(),
            );
            let tx = hellas_kernel::Tx::move_action(start.clone());
            case.relays
                .source
                .local
                .submit_tx(hellas_chain::domain::Transaction::Kernel(tx.clone()))
                .await
                .unwrap();
            let block = case.devnet.seal().await;
            assert!(
                block
                    .txs()
                    .iter()
                    .any(|found| matches!(found, hellas_chain::domain::Transaction::Kernel(found) if *found == tx))
            );
            let source = hellas_chain::WorkBlocks::new(case.devnet.validator_light_client(0));
            let snapshot = source
                .work_channel_snapshot(hellas_chain::WorkChannelQuery {
                    edge: channel.edge(),
                    funding: Default::default(),
                })
                .await
                .unwrap()
                .unwrap();
            let pending = *snapshot.record().unwrap();
            let (cert, sig) = certificate;
            let provider = provider_settlement();
            let digest = hellas_kernel::raise_digest(
                channel.network(),
                channel.edge(),
                channel.payment_terms_hash(),
                pending.start_id,
                hellas_kernel::Side::B,
                &cert,
            );
            let signer = channel
                .payment_terms()
                .parties
                .get(hellas_kernel::Side::B)
                .authority_of(provider.party_key())
                .unwrap();
            let tx = hellas_kernel::Tx::move_action(hellas_kernel::Move {
                edge: channel.edge(),
                terms: hellas_kernel::Terms::channel(*channel.payment_terms()),
                action: hellas_kernel::ChannelAction::Raise {
                    start_id: pending.start_id,
                    side: hellas_kernel::Side::B,
                    cert: hellas_kernel::SignedLane {
                        cert,
                        auth: hellas_kernel::PartyAuth::signer(sig),
                    },
                    auth: hellas_kernel::PartyAuth::new(signer, provider.sign(digest).into()),
                },
            });
            case.relays
                .source
                .local
                .submit_tx(hellas_chain::domain::Transaction::Kernel(tx.clone()))
                .await
                .unwrap();
            let block = case.devnet.seal().await;
            assert!(
                block
                    .txs()
                    .iter()
                    .any(|found| matches!(found, hellas_chain::domain::Transaction::Kernel(found) if *found == tx))
            );
            assert!(
                case.devnet.height()
                    < pending.start_height + channel.payment_terms().timing.response
            );

            let receipt = settle(&mut case.devnet, &case.options, setup_id, &case.owner).await;
            assert_eq!(
                receipt.provider_payout,
                PRICE + channel.payment_terms().side[0].penalty.understate
            );
            assert_eq!(
                receipt.client_returned + receipt.provider_payout,
                CLIENT_FUNDING
            );
            assert_proof_read(&case.relays);
            assert_eq!(
                read_receipt(&case.options, setup_id, &case.owner).await,
                Some(receipt)
            );
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

/// A client that opens a close below what it already signed for is answered
/// by the running provider's own clock, inside the response window: the
/// provider follows the channel by proof reads alone, sees the contest in
/// the pending-close slot, and its answer lands before the deadline's block
/// time. Settlement then pays the earned amount and the omission penalty,
/// read back from the two payout coins.
#[test]
fn a_client_understatement_is_answered_by_the_provider_clock_within_the_window() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let open = open_case(&case, SessionOpenMode::Any);
            let mut session = include_submissions(&mut case.devnet, open).await.unwrap();
            run_job(&case, &mut session).await;
            let channel = session.descriptor().channel().clone();
            let setup_id = session.setup_id();
            session.shutdown().await;
            drop(session);

            // The client claims nothing, although it signed for PRICE.
            let start = signed_start(
                &channel,
                hellas_kernel::Side::A,
                case.devnet.height(),
                None,
                &client_settlement(),
            );
            let tx = hellas_kernel::Tx::move_action(start);
            assert_eq!(
                case.devnet
                    .validator_light_client(0)
                    .submit_tx(hellas_chain::domain::Transaction::Kernel(tx))
                    .await
                    .unwrap(),
                hellas_chain::SubmitTxOutcome::Enqueued
            );
            case.devnet.seal().await;
            let deadline = case.devnet.height() + channel.payment_terms().timing.response;

            // Keep finalizing blocks until the provider answers from its own journal.
            let query = hellas_chain::work_view::WorkChannelQuery {
                edge: channel.edge(),
                funding: Default::default(),
            };
            let local = hellas_chain::WorkBlocks::new(case.devnet.validator_light_client(0));
            let answered = sealing_while(&mut case.devnet, Duration::from_millis(500), async {
                loop {
                    let snapshot = local
                        .work_channel_snapshot(query.clone())
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(
                        snapshot.block().height < deadline,
                        "provider missed its answer deadline: {:?}",
                        snapshot.record()
                    );
                    if let Some(pending) = snapshot.record()
                        && pending.spoke[1]
                    {
                        return (*pending, snapshot.block().height);
                    }
                    hellas_channel::test_support::context()
                        .sleep(Duration::from_millis(100))
                        .await;
                }
            })
            .await;
            let (pending, seen_at) = answered;
            assert_eq!(
                pending.start_height + channel.payment_terms().timing.response,
                deadline
            );
            assert!(
                seen_at < deadline,
                "the answer is in a block stamped before the deadline"
            );
            assert_eq!(
                pending.lanes[0], PRICE,
                "the answer spends the certificate the client left out"
            );
            assert!(
                pending.lanes[0] > pending.claim,
                "the understatement incurs the committed penalty"
            );

            let receipt = settle(&mut case.devnet, &case.options, setup_id, &case.owner).await;
            assert_eq!(
                receipt.provider_payout,
                PRICE + channel.payment_terms().side[0].penalty.understate,
                "the provider's payout coin holds the earned amount and the penalty"
            );
            assert_eq!(
                receipt.client_returned + receipt.provider_payout,
                CLIENT_FUNDING
            );
            case.provider.shutdown().await.unwrap();
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

fn cli_command(
    home: &std::path::Path,
    passkey: Option<&std::path::Path>,
    chain_path: &std::path::Path,
) -> tokio::process::Command {
    let binary =
        std::env::var_os("HELLAS_CLI_TEST_BINARY").expect("CLI integration gate supplies binary");
    let mut command = tokio::process::Command::new(binary);
    command.arg("--home").arg(home);
    if let Some(passkey) = passkey {
        command.arg("--passkey").arg(passkey);
    }
    command.arg("--chain-config").arg(chain_path);
    command
}

/// Writes the CLI's view of this scenario into `state`: the client identity
/// whose node signer ([0x21; 32]) already holds the funding delegation, the
/// owner passkey, and a custom chain file naming this devnet and its relays.
/// Returns the passkey path and the chain file path.
fn write_cli_home(
    case: &PaidScenario,
    state: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let root = case.root.path();
    hellas_sdk::identity::create_for_test(&state.join("identity"), client_producer());
    let passkey = root.join("cli-passkey");
    hellas_private::write_atomically(&passkey, ".writing", &[0x13; 32]).unwrap();
    let chain_path = root.join("cli-chain.json");
    let mut profile = case.options.config.chain.to_file();
    profile.validators.clone_from(&case.relays.urls);
    std::fs::write(&chain_path, serde_json::to_vec(&profile).unwrap()).unwrap();
    (passkey, chain_path)
}

use super::http_fixture::{Mock, Reply, operation};
const PATH: &str = "/v1/chat/completions";
const LONG: &str = "/v1/long";
const ANSWER: &str = r#"{"choices":[{"message":{"content":"paid hello"}}]}"#;
const CAP: usize = 20_000;
fn cli_reply(path: &str) -> Reply {
    let long = path == LONG;
    Reply {
        status: 200,
        content: "application/json",
        bytes: if long {
            vec![b'x'; 4 * CAP]
        } else {
            ANSWER.into()
        },
        chunked: long,
    }
}

/// Buy through the public CLI against the simulated chain: a purchase whose
/// reader fails, a response cut by the buyer's cap, then a job folder settled
/// in the same command. The failed reader's command is repeated once the
/// provider is gone and its channel closed, and charges nothing.
#[test]
#[ignore = "requires the CLI executable supplied by the CLI integration gate"]
fn cli_buys_a_paid_job_end_to_end() {
    use hellas_sdk::{job::Job, node};
    // Keep a merged stdout/stderr pipe full until the command has exited.
    async fn blocked_failure(mut command: tokio::process::Command) {
        use std::io::Write as _;
        let (_reader, mut writer) = std::io::pipe().unwrap();
        command
            .stdout(writer.try_clone().unwrap())
            .stderr(writer.try_clone().unwrap());
        std::thread::spawn(move || while writer.write_all(&[0; 4096]).is_ok() {});
        let status = tokio::select! {
            status = command.kill_on_drop(true).status() => status.unwrap(),
            () = hellas_channel::test_support::context().sleep(Duration::from_secs(10)) =>
                panic!("blocked diagnostics held the failed command open"),
        };
        assert_eq!(status.code(), Some(1));
    }
    run(|runtime| {
        Box::pin(async move {
            let mock = Mock::start(cli_reply).await;
            let sold = [PATH, LONG].map(|path| operation(path, &[], 65536));
            let mut case = paid_fixture_for(runtime, Some(mock.backend(sold.into()))).await;
            let root = case.root.path().to_path_buf();
            let state = root.join("cli-buyer");
            std::fs::create_dir_all(&state).unwrap();
            let (passkey, chain_path) = write_cli_home(&case, &state);
            let hellas_fetch::HttpTrustRoots::Certificates { der_base64 } = &mock.tls.roots else {
                unreachable!()
            };
            use base64::Engine as _;
            let der = base64::engine::general_purpose::STANDARD.decode(&der_base64[0]);
            std::fs::write(root.join("root.der"), der.unwrap()).unwrap();
            std::fs::write(root.join("body.json"), "{}").unwrap();
            let provider = case.options.provider;
            let unfunded = root.join("unfunded");
            let cli = |command: &str,
                       arguments: &[&dyn AsRef<std::ffi::OsStr>],
                       key: Option<&std::path::Path>| {
                let home = if key.is_some() { &state } else { &unfunded };
                let mut cli = cli_command(home, key, &chain_path);
                cli.arg(command);
                cli.arg("--provider").arg(provider.to_string());
                // The fixture chain seals far faster than a watcher polls, and
                // its provider asks the buyer for collateral.
                cli.args(["--min-response-wait", "1ms"]);
                cli.args(["--max-deposit", &CLIENT_DEPOSIT.to_string()]);
                for address in &case.options.provider_addrs {
                    cli.arg("--address").arg(address.to_string());
                }
                for validator in &case.relays.urls {
                    cli.arg("--validator").arg(validator);
                }
                cli.args(arguments);
                cli
            };
            let fetch = |path: &str, pay: u64, output: &std::path::Path| {
                let url = format!("{}{path}", mock.origin);
                let mut cli = cli(
                    "fetch",
                    &[&url, &"--contract", &"http", &"-X", &"POST"],
                    Some(&passkey),
                );
                cli.args(["--timeout", if pay < PRICE { "3s" } else { "120s" }]);
                cli.args(["-H", "content-type: application/json", "--data"]);
                cli.arg(format!("@{}", root.join("body.json").display()));
                cli.arg("--tls-root").arg(root.join("root.der"));
                cli.arg("--pay")
                    .arg(pay.to_string())
                    .arg("--output")
                    .arg(output);
                cli
            };
            let calls = || mock.seen.lock().unwrap().len();
            let folder = |stderr: &str| {
                let line = stderr.lines().find_map(|line| line.strip_prefix("job: "));
                std::path::PathBuf::from(line.unwrap())
            };

            // The command driver now owns the block cadence and seals queued payments.
            let mut unkept = fetch(PATH, PRICE, &root.join("missing/reply"));
            let mut cut = fetch(LONG, PRICE, &root.join("cut"));
            cut.arg("--max-response-bytes").arg(CAP.to_string());
            let request = hellas_fetch::http::HttpFetchRequest {
                url: format!("{}{PATH}", mock.origin),
                method: "POST".into(),
                headers: [("content-type".into(), "application/json".into())].into(),
                body_base64: String::new(),
                tls: Some(mock.tls.clone()),
                max_response_bytes: 65536,
            };
            let job = Job::fetch(
                shared_http_target(),
                PRICE,
                hellas_rpc::FetchContract::http().unwrap(),
                "openai".into(),
                "responses".into(),
                serde_json::to_vec(&request).unwrap(),
                Assurance::ProducerSigned,
            );
            let job_dir = root.join("cli-job");
            job.unwrap().save(&job_dir).await.unwrap();
            // A saved job queues its quote before the funding step discovers
            // the empty wallet. Neither the quote nor the error may block exit.
            let unfunded = || {
                cli(
                    "transact",
                    &[&"--job", &job_dir, &"--timeout", &"120s"],
                    None,
                )
            };
            let failed = unfunded().output().await.unwrap();
            let text = String::from_utf8_lossy(&failed.stderr);
            assert!(!failed.status.success());
            assert!(
                text.contains("Paid quote:") && text.contains("eligible coins provide 0"),
                "{text}"
            );
            blocked_failure(unfunded()).await;
            assert_eq!(calls(), 0);

            let mut settled = cli(
                "transact",
                &[&"--job", &job_dir, &"--settle", &"--timeout", &"120s"],
                Some(&passkey),
            );
            case.devnet.stop_certifying().await;
            let mut shown = Vec::new();
            for (at, command) in [&mut unkept, &mut cut, &mut settled]
                .into_iter()
                .enumerate()
            {
                let output =
                    sealing_while(&mut case.devnet, PAID_JOB_SEAL_PERIOD, command.output())
                        .await
                        .unwrap();
                let text = [output.stdout, output.stderr].concat();
                let text = String::from_utf8(text).unwrap();
                assert_eq!(output.status.success(), at == 2, "{text}");
                assert_eq!(calls(), at + 1, "{text}");
                shown.push(text);
            }
            assert!(shown[1].contains("cut by the response cap"), "{}", shown[1]);
            assert!(shown[1].contains(&format!("paid {PRICE}")), "{}", shown[1]);
            let prefix = std::fs::read(root.join("cut")).unwrap();
            assert!((1..=CAP).contains(&prefix.len()), "{}", prefix.len());
            assert!(prefix.iter().all(|byte| *byte == b'x'));
            assert!(shown[2].contains(&format!("paid {PRICE}")), "{}", shown[2]);
            let payout = format!("provider payout {}", 3 * PRICE);
            assert!(shown[2].contains(&payout), "{}", shown[2]);

            // The provider is gone. The same purchases are all there to read.
            case.provider.shutdown().await.unwrap();
            let node = node::Node::open(
                node::NodeConfig::from_identity(
                    &hellas_sdk::identity::load_existing(&state.join("identity")).unwrap(),
                    Some(&hellas_channel::test_support::passkey_of(
                        FRIEND.principal(),
                    )),
                    &StoreLocation::from_home(&state, Crash),
                    &case.devnet.profile(0),
                    hellas_channel::test_support::context(),
                )
                .unwrap(),
            )
            .await
            .unwrap();
            let [channel] = &node.retained_channels(Some(provider)).await.unwrap()[..] else {
                panic!("one channel paid for every job")
            };
            let channel = channel.clone().with_validators(case.relays.urls.clone());
            let receipt = node.settlement(&channel).await.unwrap().unwrap();
            assert_eq!(receipt.provider_payout, 3 * PRICE);
            for (at, reported) in [(0, false), (1, true)] {
                let job = Job::load(&folder(&shown[at])).await.unwrap();
                let (id, _) = node.find_paid(&job).await.unwrap().unwrap();
                let facts = node.recover(id).await.unwrap();
                assert_eq!(facts.payment, node::Payment::Paid);
                assert_eq!(
                    (facts.terminal, facts.reported),
                    (node::Terminal::Verified, reported)
                );
                let mut resumed = node.resume_with(id, job).await.unwrap();
                assert_eq!(resumed.result().await.unwrap().paid.unwrap().price, PRICE);
            }
            node.shutdown().await.unwrap();
            let kept = root.join("reply");
            // This saved-price refusal is an ordinary error before any output,
            // not the expiry of --timeout or an interrupt.
            blocked_failure(fetch(PATH, PRICE - 1, &kept)).await;
            for (pay, accepted) in [(PRICE - 1, false), (PRICE + 5, true)] {
                let output = fetch(PATH, pay, &kept).output().await.unwrap();
                let text = String::from_utf8_lossy(&output.stderr);
                assert_eq!(output.status.success(), accepted, "{text}");
                assert_eq!(text.contains("above --pay"), !accepted, "{text}");
            }
            assert_eq!(std::fs::read(&kept).unwrap(), ANSWER.as_bytes());
            assert_eq!(calls(), 3);
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

/// The CI demo: `gateway --config` names a paid backend and `MODEL@shop`,
/// with no hand-written routes. The gateway reads the provider's offered
/// HTTP terms by quote, then one request funds a channel and returns the
/// provider-signed upstream response.
#[test]
#[ignore = "requires the CLI executable supplied by the CLI integration gate"]
fn cli_gateway_buys_paid_fetch_through_a_model_on_a_paid_backend() {
    run(|runtime| {
        Box::pin(async move {
            let mock = Mock::start(cli_reply).await;
            let mut case = paid_fixture_for(
                runtime,
                Some(mock.backend(vec![operation(PATH, &[], 65536)])),
            )
            .await;
            let root = case.root.path().to_path_buf();
            let state = root.join("cli-gateway");
            std::fs::create_dir_all(&state).unwrap();
            let (passkey, chain_path) = write_cli_home(&case, &state);
            let config = root.join("cli-gateway.toml");
            std::fs::write(
                &config,
                toml::to_string(&serde_json::json!({
                    "models": ["grok@shop"],
                    "listeners": {"api": {"kind": "http", "bind": "127.0.0.1:0", "require_auth": false}},
                    "backends": {"shop": {
                        "kind": "paid", "max_in_flight": 1, "max_price": PRICE,
                        "provider": case.options.provider.to_string(),
                        "addresses": case.options.provider_addrs,
                        "timeout_seconds": 120,
                        // The fixture chain seals far faster than a watcher polls.
                        "acceptance": {"min_response_wait_ms": 1, "max_deposit": CLIENT_DEPOSIT},
                    }},
                }))
                .unwrap(),
            )
            .unwrap();
            let log = root.join("cli-gateway.log");
            let output = std::fs::File::create(&log).unwrap();
            let mut gateway = cli_command(&state, Some(&passkey), &chain_path)
                .arg("gateway")
                .arg("--config")
                .arg(&config)
                .stdin(std::process::Stdio::null())
                .stdout(output.try_clone().unwrap())
                .stderr(output)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let address = loop {
                let text = std::fs::read_to_string(&log).unwrap();
                if let Some((address, _)) = text
                    .split_once("Gateway: ")
                    .and_then(|(_, tail)| tail.split_once('\n'))
                {
                    break address.to_owned();
                }
                assert!(
                    gateway.try_wait().unwrap().is_none(),
                    "gateway exited: {text}"
                );
                hellas_channel::test_support::context()
                    .sleep(Duration::from_millis(50))
                    .await;
            };
            let text = std::fs::read_to_string(&log).unwrap();
            assert!(
                text.lines()
                    .any(|row| row.starts_with(&format!("grok\ttext\tPOST {PATH}\tshop\tUp\t"))),
                "{text}"
            );
            let request = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .post(format!("{address}{PATH}"))
                .header("content-type", "application/json")
                .body(r#"{"model":"grok","messages":[]}"#)
                .send();
            // The request driver now owns the block cadence and seals the funding.
            case.devnet.stop_certifying().await;
            let response = sealing_while(&mut case.devnet, PAID_JOB_SEAL_PERIOD, request)
                .await
                .unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let body = response.text().await.unwrap();
            let text = std::fs::read_to_string(&log).unwrap();
            assert_eq!(status, reqwest::StatusCode::OK, "{body}\n{text}");
            assert_eq!(body, ANSWER);
            assert!(headers.contains_key("x-hellas-provider"), "{headers:?}");
            assert!(
                headers.contains_key("x-hellas-commitment-bin"),
                "{headers:?}"
            );
            assert_eq!(mock.seen.lock().unwrap().len(), 1);
            gateway.kill().await.unwrap();
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

/// Opens a channel, buys one job, then kills the buyer: no shutdown, no
/// close, and its home (journals and funding records) is deleted.
async fn buyer_dies_after_one_job(case: &mut PaidScenario) -> PaidChannel {
    let open = open_case(case, SessionOpenMode::Any);
    let mut session = include_submissions(&mut case.devnet, open).await.unwrap();
    run_job(case, &mut session).await;
    let channel = session.descriptor().channel().clone();
    drop(session);
    case.endpoint.close().await;
    std::fs::remove_dir_all(&case.client_home).unwrap();
    channel
}

// Visit the horizons in opening order. Wait for every payment before
// advancing through settlement so one close cannot skip the next response.
async fn settle_channels(devnet: &mut Devnet, channels: &[&PaidChannel]) {
    let mut through = 0;
    for channel in channels {
        let terms = channel.payment_terms();
        devnet.seal_through(terms.horizon.get()).await;
        let answered = wait_for_channel(devnet, channel.edge(), |snapshot| {
            snapshot.edge().is_none()
                || snapshot
                    .record()
                    .is_some_and(|record| record.lanes[0] == PRICE)
        })
        .await;
        if let Some(record) = answered.record() {
            let window = terms.timing.response.max(terms.timing.evidence);
            through = through.max(record.start_height + window);
        }
    }
    devnet.seal_through(through).await;
    for channel in channels {
        wait_for_channel(devnet, channel.edge(), |snapshot| snapshot.edge().is_none()).await;
    }
}

/// The provider's payout from a close of `edge` that returned to both sides.
async fn provider_earnings(devnet: &Devnet, edge: hellas_kernel::EdgeId) -> Option<u64> {
    let earnings =
        hellas_kernel::Payout::new(PROVIDER_OWNER.key().into_kernel(), PRICE).id(edge, 1);
    holdings(devnet, PROVIDER_OWNER.key())
        .await
        .into_iter()
        .find(|(id, _)| *id == earnings)
        .map(|(_, value)| value)
}

async fn client_total(devnet: &Devnet) -> u64 {
    holdings(devnet, CLIENT_OWNER.key())
        .await
        .iter()
        .map(|(_, value)| value)
        .sum()
}

/// A buyer killed after paid work never closes. The provider alone ends the
/// channel at its horizon: it is paid for the signed job and the buyer's
/// remainder returns to the buyer's owner.
#[test]
fn the_provider_settles_a_dead_buyers_channel_at_the_horizon() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let channel = Box::pin(buyer_dies_after_one_job(&mut case)).await;
            Box::pin(settle_channels(&mut case.devnet, &[&channel])).await;
            assert_eq!(
                provider_earnings(&case.devnet, channel.edge()).await,
                Some(PRICE)
            );
            assert_eq!(
                client_total(&case.devnet).await,
                CLIENT_OWNER.balance - PRICE
            );
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

/// The same buyer identity returns with a fresh home while its old channel
/// is still open. It is served at once on a new channel, and the old
/// channel still settles; each signed job is paid exactly once.
#[test]
fn a_buyer_that_lost_its_journal_is_served_while_its_old_channel_settles() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let old = Box::pin(buyer_dies_after_one_job(&mut case)).await;
            let mut options = case.options.clone();
            options.content = fresh_client_content(&case.root.path().join("fresh-store")).await;
            options.config.chain = case
                .devnet
                .chain_dir(&case.root.path().join("fresh-home"), 0)
                .with_validators(case.relays.urls.clone())
                .unwrap();
            let owner = buyer_owner(case.approvals.clone(), &options.config.chain);
            let endpoint = bind_paid_endpoint(case.client_transport.clone())
                .await
                .unwrap();
            let open = open_session(&options, &endpoint, owner, SessionOpenMode::Any);
            let mut session = include_submissions(&mut case.devnet, open).await.unwrap();
            let channel = session.descriptor().channel().clone();
            assert_ne!(channel.edge(), old.edge());
            assert!(
                case.devnet.height() < old.payment_terms().horizon.get(),
                "served before the old channel's horizon"
            );
            run_job(&case, &mut session).await;
            session.shutdown().await;
            drop(session);
            endpoint.close().await;
            Box::pin(settle_channels(&mut case.devnet, &[&old, &channel])).await;
            for edge in [old.edge(), channel.edge()] {
                assert_eq!(provider_earnings(&case.devnet, edge).await, Some(PRICE));
            }
            assert_eq!(
                client_total(&case.devnet).await,
                CLIENT_OWNER.balance - 2 * PRICE
            );
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

//! Exercise real client processes against the same provider and certified chain.
use super::devnet::*;
use super::live;
use futures::{TryStreamExt as _, future::BoxFuture};
use hellas_auth::{
    Digest,
    authority::{AuthorityError, PasskeyAssertion},
    test_support::actors::FRIEND,
};
use hellas_authority::authenticator::{Authenticator, PublicKey};
use hellas_chain::{
    chain_dir::ChainDir,
    test_support::devnet::{Devnet, run},
};
use hellas_channel::{model::bundle::SetupId, test_support::context};
use hellas_gateway::WorkEvent;
use hellas_private::{Durability, StoreLocation};
use hellas_rpc::{Assurance, output::OutputEvent};
use hellas_sdk::chain_home::open_client_content;
use hellas_sdk::{
    client::ProviderAddress,
    client_owner::{ClientOwner, ClientOwnerError},
    engine::{ExecutionError, Stored, open_paid},
    job::Job,
    paid_client::{
        self, FundingApproval, PaidClientError, PaidWorkOptions, PaidWorkSession,
        SessionFundingOptions, SessionOpenMode,
    },
    work_config::WorkConfig,
};
use sqlx::Row as _;
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

const APP: [u8; 16] = [7; 16];
const ORIGINAL: [u8; 16] = [0x57; 16];
const REAUTHORIZED: [u8; 16] = [0x58; 16];
const INITIAL_DEPOSIT_LIMIT: u64 = 200;

// The application allowance survives buyer process death independently of the
// wallet. A second distinct approval or a second passkey prompt fails the test.
struct Budget(PathBuf);

impl FundingApproval for Budget {
    fn reservation(&self, _: hellas_kernel::NetworkId, _: iroh::EndpointId) -> [u8; 16] {
        APP
    }
    fn reserve(&self, id: [u8; 16], amount: u64) -> BoxFuture<'_, Result<(), PaidClientError>> {
        assert_eq!((id, amount), (APP, CLIENT_FUNDING));
        Durability::Power
            .write_if_absent(&self.0.join("approval"), ".part", &amount.to_be_bytes())
            .unwrap();
        self.recover(id, amount)
    }
    fn recover(&self, id: [u8; 16], amount: u64) -> BoxFuture<'_, Result<(), PaidClientError>> {
        Box::pin(async move {
            assert_eq!(id, APP);
            assert_eq!(
                fs::read(self.0.join("approval")).unwrap(),
                amount.to_be_bytes()
            );
            Ok(())
        })
    }
}
#[async_trait::async_trait]
impl Authenticator for Budget {
    fn public_key(&self) -> Result<PublicKey, AuthorityError> {
        FRIEND.passkey().public_key()
    }
    async fn assert(&self, challenge: Digest) -> Result<PasskeyAssertion, AuthorityError> {
        assert!(
            Durability::Power
                .write_if_absent(&self.0.join("prompt"), ".part", challenge.as_bytes())
                .unwrap()
        );
        FRIEND.passkey().assert(challenge).await
    }
}

fn saved_attempt(options: &PaidWorkOptions, id: [u8; 16]) -> (Job, Stored) {
    let job = Job::fetch(
        shared_http_target(),
        PRICE,
        hellas_rpc::FetchContract::http().unwrap(),
        "openai".into(),
        "responses".into(),
        BODY.to_vec(),
        Assurance::ProducerSigned,
    )
    .unwrap();
    let attempt = Stored::paid(
        &options.config.chain,
        options.provider,
        FRIEND.principal(),
        &job,
        id,
    );
    (job, attempt)
}

fn wallet(chain: &ChainDir, auth: Arc<dyn Authenticator>) -> Arc<ClientOwner> {
    Arc::new(ClientOwner::new(auth, client_settlement().party_key(), chain).unwrap())
}

fn budget(chain: &ChainDir) -> (Arc<Budget>, Arc<ClientOwner>) {
    let gate = Arc::new(Budget(chain.home().to_path_buf()));
    let owner = wallet(chain, gate.clone());
    (gate, owner)
}

async fn open(
    options: &PaidWorkOptions,
    endpoint: &iroh::Endpoint,
    id: [u8; 16],
) -> Result<PaidWorkSession, Box<ExecutionError>> {
    let (budget, owner) = budget(&options.config.chain);
    let (job, stored) = saved_attempt(options, id);
    let mut attempt = stored.open().await?;
    open_paid(
        options.clone(),
        endpoint.clone(),
        client_settlement(),
        owner,
        SessionFundingOptions {
            approval: Some(budget),
            on_quote: None,
        },
        &job,
        None,
        Some(&mut attempt),
    )
    .await
    .map_err(Box::new)
}

async fn retained(chain: &ChainDir) -> (ProviderAddress, SetupId) {
    let list = |provider| {
        paid_client::retained_wallet_channels(
            chain,
            provider,
            FRIEND.principal(),
            client_settlement().party_key(),
        )
    };
    let channels = list(None).await.unwrap();
    assert_eq!(channels.len(), 1);
    assert_eq!(list(Some(channels[0].0)).await.unwrap(), channels);
    (channels[0].0, channels[0].1.setup_id)
}

async fn reject_changed_approval(options: &PaidWorkOptions, endpoint: &iroh::Endpoint) {
    // A signed-only lookup must not sign, and an untagged
    // open may not repurpose the application's reserved coins.
    let (gate, owner) = budget(&options.config.chain);
    assert!(matches!(
        Box::pin(paid_client::recover_funding_intent(
            options,
            &owner,
            APP,
            Some(&*gate)
        ))
        .await,
        Err(PaidClientError::Owner(_))
    ));
    let try_open = |options, approval| {
        PaidWorkSession::open(
            options,
            endpoint.clone(),
            client_settlement(),
            owner.clone(),
            SessionOpenMode::Any,
            SessionFundingOptions {
                approval,
                on_quote: None,
            },
        )
    };
    assert!(matches!(
        try_open(options.clone(), None).await,
        Err(PaidClientError::Owner(_))
    ));
    // The quote fits but its unsigned delegation exceeds the lowered ceiling.
    let mut lower = options.clone();
    lower.acceptance.max_deposit = CLIENT_DEPOSIT;
    assert!(matches!(
        try_open(lower, Some(gate)).await,
        Err(PaidClientError::Owner(ClientOwnerError::Record(
            "pending delegation exceeds current funding authority"
        )))
    ));
    assert!(!options.config.chain.home().join("prompt").exists());
}

async fn child(step: &str) {
    let home = StoreLocation::from_home(
        &PathBuf::from(std::env::var_os(live::ROOT).unwrap()),
        Durability::Crash,
    );
    let chain = ChainDir::discover(&home).unwrap().pop().unwrap();
    let settlement = if step == "discharge" {
        Some(retained(&chain).await)
    } else {
        None
    };
    let options = PaidWorkOptions {
        content: open_client_content(&chain).await.unwrap(),
        config: WorkConfig::from_chain_dir(chain).unwrap(),
        provider: settlement
            .map(|(address, _)| address)
            .unwrap_or_else(|| std::env::var("SELLER").unwrap().parse().unwrap()),
        provider_addrs: serde_json::from_str(&std::env::var("ROUTES").unwrap()).unwrap(),
        assurance: Assurance::ProducerSigned,
        apple_policy: Default::default(),
        expected_price: PRICE,
        acceptance: hellas_channel::model::acceptance::TermsAcceptance {
            min_response_wait: Duration::ZERO,
            // Once signed, a lower ceiling still permits exact replay.
            max_deposit: if step == "submission" {
                CLIENT_DEPOSIT
            } else {
                INITIAL_DEPOSIT_LIMIT
            },
            ..Default::default()
        },
        timeout: Some(Duration::from_secs(90)),
        context: Arc::new(context()),
    };
    if let Some((_, id)) = settlement {
        assert!(options.provider_addrs.is_empty());
        settle(&options, id).await;
    } else {
        let endpoint = bind_paid_endpoint(iroh::SecretKey::from_bytes(&[0x42; 32]))
            .await
            .unwrap();
        // Binding alone cannot authorize a signature. A fresh operation can
        // explicitly request the same split under the same application budget.
        // Once signed, the original operation can resume it without a new prompt.
        let id = if step == "signing" {
            REAUTHORIZED
        } else {
            ORIGINAL
        };
        open(&options, &endpoint, id).await.unwrap();
    }
    panic!("buyer passed {step} without stopping");
}

async fn kill_at(options: &PaidWorkOptions, step: &str) {
    let home = options.config.chain.home();
    let marker = format!("stopped-{step}");
    let name = "funding::interrupted_funding_resumes_the_same_reservation_and_signed_reshape";
    let seller = if step == "discharge" {
        String::new()
    } else {
        options.provider.to_string()
    };
    let routes = serde_json::to_string(&options.provider_addrs).unwrap();
    let mut process = live::child(home, name, step)
        .env("HELLAS_TEST_FUNDING_READY", home.join(&marker))
        .env("HELLAS_TEST_FUNDING_STOP", step)
        .env("SELLER", seller)
        .env("ROUTES", routes)
        .spawn()
        .unwrap();
    live::wait(home, step, &mut process, &marker, Duration::from_secs(100)).await;
    live::kill(&mut process).await;
}

fn with_buyer(
    test: impl AsyncFnOnce(PaidScenario<(), ()>) -> Result<(), Box<dyn std::error::Error + Send + Sync>>,
) {
    run(|runtime| {
        Box::pin(async move {
            let case = scenario(
                runtime,
                None,
                true,
                async |net| ((), net.light_client_urls()),
                async |_, _, _, _| (),
            )
            .await;
            Box::pin(test(case)).await.unwrap();
        })
    })
}

async fn release(mut session: PaidWorkSession) -> SetupId {
    let id = session.setup_id();
    session.shutdown().await;
    id
}

async fn settle(
    options: &PaidWorkOptions,
    setup: SetupId,
) -> paid_client::FinalizedChannelSettlement {
    paid_client::settle_channel(options, setup, FRIEND.principal(), &client_settlement())
        .await
        .unwrap()
}

async fn seal_close(
    net: &mut Devnet,
    options: &PaidWorkOptions,
    setup: SetupId,
) -> paid_client::FinalizedChannelSettlement {
    sealing_while(net, Duration::from_millis(100), settle(options, setup)).await
}

#[test]
fn interrupted_funding_resumes_the_same_reservation_and_signed_reshape() {
    if let Ok(step) = std::env::var("HELLAS_TEST_FUNDING_STOP") {
        return run(|_| Box::pin(child(&step)));
    }
    with_buyer(async |mut case| {
        drop(case.owner);
        let options = &mut case.options;
        options.acceptance.max_deposit = INITIAL_DEPOSIT_LIMIT;
        let chain = &options.config.chain;
        let mut reservation = None;
        let mut original = None;
        for step in [
            "approval",
            "reservation",
            "binding",
            "signing",
            "submission",
            "confirmation",
            "offer",
            "claim",
            "channel",
        ] {
            if step == "channel" {
                include_submissions(&mut case.devnet, kill_at(options, step)).await;
            } else {
                kill_at(options, step).await;
            }
            let mut db = buyer_wallet(chain).await;
            #[expect(
                clippy::disallowed_methods,
                reason = "inspect raw post-kill storage before the wallet can repair it"
            )]
            let rows = sqlx::query("SELECT * FROM reservation")
                .fetch_all(&mut db)
                .await?;
            assert_eq!(rows.len(), 1);
            let row = &rows[0];
            let plan = [
                "id",
                "provider",
                "inputs",
                "coin",
                "delegation",
                "change_value",
                "floor_height",
                "floor_payload",
            ]
            .map(|column| row.get::<Vec<u8>, _>(column));
            assert_eq!(reservation.get_or_insert_with(|| plan.clone()), &plan);
            assert_eq!(row.get::<Vec<u8>, _>("app"), APP);
            for column in ["requested", "approved"] {
                if column == "requested" || step != "approval" {
                    assert_eq!(row.get::<Vec<u8>, _>(column), CLIENT_FUNDING.to_be_bytes());
                }
            }
            let bound = !matches!(step, "approval" | "reservation");
            let unsigned = !bound || step == "binding";
            #[expect(
                clippy::disallowed_methods,
                reason = "compare both stores after a real process kill"
            )]
            let bindings = sqlx::query_as::<_, (Vec<u8>, Option<Vec<u8>>)>(
                "SELECT id, funding FROM operation ORDER BY id",
            )
            .fetch_all(&mut live::reader(chain).await)
            .await?;
            let mut expected = vec![(ORIGINAL.to_vec(), bound.then(|| plan[0].clone()))];
            if !unsigned {
                expected.push((REAUTHORIZED.to_vec(), Some(plan[0].clone())));
            }
            assert_eq!(bindings, expected);
            assert_eq!(chain.home().join("prompt").exists(), !unsigned);
            if unsigned {
                assert!(row.get::<Option<Vec<u8>>, _>("signed").is_none());
            } else {
                let signed: Vec<u8> = row.get("signed");
                assert_eq!(original.get_or_insert(signed.clone()), &signed);
            }
            if bound {
                let attempt = saved_attempt(options, ORIGINAL).1.reopen().await?;
                assert!(attempt.inspect().await?.target_bound);
            }
            if step == "reservation" {
                reject_changed_approval(options, &case.endpoint).await;
            }
            if step == "binding" {
                assert!(matches!(
                    open(options, &case.endpoint, ORIGINAL).await,
                    Err(error) if matches!(*error,ExecutionError::Paid(PaidClientError::Owner(
                        ClientOwnerError::Record("funding reservation mismatch")
                    )))
                ));
                assert!(!chain.home().join("prompt").exists());
                assert!(!case.devnet.has_pending_transactions().await);
            }
            if step == "submission" {
                assert!(case.devnet.has_pending_transactions().await);
                case.devnet.seal().await;
            }
        }
        options.content.close().await;
        options.content = open_client_content(chain).await?;
        let resume = || open(options, &case.endpoint, ORIGINAL);
        let id = release(
            include_submissions(&mut case.devnet, resume())
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(id, release(resume().await.unwrap()).await);
        assert_eq!(retained(chain).await, (options.provider, id));
        let reshapes = client_reshapes(&case.devnet).await;
        assert_eq!(reshapes.len(), 1);
        assert_eq!(
            original.unwrap(),
            hellas_channel::model::work::encode_kernel(&reshapes[0])
        );
        let owner = wallet(chain, Arc::new(FRIEND.passkey()));
        let recovered = paid_client::recover_funding_channels(options, &owner).await?;
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].reservation, APP);
        assert_eq!(recovered[0].setup_id, id);
        assert_eq!(recovered[0].funding_value, CLIENT_FUNDING);
        assert_eq!(case.upstream.calls(), 0);
        case.endpoint.close().await;
        case.provider.shutdown().await?;
        case.devnet.shutdown().await;
        Ok(())
    });
}

#[test]
fn a_cancelled_approval_frees_its_coins_once_the_delegation_expires() {
    use std::sync::atomic::Ordering::SeqCst;
    with_buyer(async |mut case| {
        // The least scope that fits the seller's terms, with room for new blocks.
        let limits = &mut case.options.acceptance;
        (limits.max_horizon_blocks, limits.max_close_window) = (CHANNEL_LIFETIME + 20, 20);
        let options = &case.options;
        let reserved = async || {
            #[expect(clippy::disallowed_methods, reason = "inspect the stored split")]
            let row = sqlx::query("SELECT id, signed FROM reservation")
                .fetch_one(&mut buyer_wallet(&options.config.chain).await)
                .await
                .unwrap();
            let signed = row.get::<Option<Vec<u8>>, _>("signed").is_some();
            (row.get::<Vec<u8>, _>("id"), signed)
        };
        let open = || {
            PaidWorkSession::open(
                options.clone(),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionOpenMode::Any,
                Default::default(),
            )
        };
        case.approvals.2.store(true, SeqCst);
        assert!(matches!(
            open().await,
            Err(PaidClientError::Owner(ClientOwnerError::Approval(
                AuthorityError::Denied
            )))
        ));
        case.approvals.2.store(false, SeqCst);
        let (abandoned, signed) = reserved().await;
        assert!(!signed);

        // The buyer's one coin backs that split, so no other can be funded.
        let expiry = case.devnet.height() + CHANNEL_LIFETIME + 40;
        case.devnet.seal_through(expiry).await;
        release(include_submissions(&mut case.devnet, open()).await.unwrap()).await;
        let (funded, signed) = reserved().await;
        assert!(signed);
        assert_ne!(funded, abandoned);
        assert_eq!(client_reshapes(&case.devnet).await.len(), 1);
        case.endpoint.close().await;
        case.provider.shutdown().await?;
        case.devnet.shutdown().await;
        Ok(())
    });
}

#[test]
fn stale_closed_wallet_cannot_hide_a_later_live_channel() {
    with_buyer(async |mut case| {
        let options = &mut case.options;
        let chain = &options.config.chain;
        options.content.close().await;
        options.content = open_client_content(chain).await?;
        let open = || {
            PaidWorkSession::open(
                options.clone(),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionOpenMode::Any,
                Default::default(),
            )
        };
        let id = release(include_submissions(&mut case.devnet, open()).await?).await;
        seal_close(&mut case.devnet, options, id).await;
        assert_ne!(
            id,
            release(include_submissions(&mut case.devnet, open()).await?).await
        );
        drop(case.owner);
        options.content.close().await;

        // Roll only the wallet back to A, leaving both setup/channel books intact.
        let mut db = buyer_wallet(chain).await;
        #[expect(
            clippy::disallowed_methods,
            reason = "restore only the closed wallet rows"
        )]
        let closed = sqlx::raw_sql(
            "DELETE FROM duty WHERE closed IS NULL;
                 DELETE FROM reservation WHERE state != 'Closed';
                 SELECT setup FROM duty WHERE closed IS NOT NULL;",
        )
        .fetch_one(&mut db)
        .await?;
        assert_eq!(closed.get::<&[u8], _>("setup"), id.as_bytes());
        drop(db);

        options.content = open_client_content(chain).await?;
        let (budget, owner) = budget(chain);
        let key = client_settlement();
        // The public quote-only API has no owner handle or warm cache.
        let mismatch = |err| {
            assert!(matches!(
                err,
                Some(PaidClientError::InputMismatch(
                    "settlement client identity or wallet setup duty"
                ))
            ))
        };
        let quote =
            paid_client::request_paid_quote(options, &case.endpoint, &key, owner.principal(), None);
        mismatch(quote.await.err());
        for _ in 0..2 {
            let result = PaidWorkSession::open(
                options.clone(),
                case.endpoint.clone(),
                key.clone(),
                owner.clone(),
                SessionOpenMode::Any,
                SessionFundingOptions {
                    approval: Some(budget.clone()),
                    on_quote: Some(Arc::new(|_| panic!("stale wallet reached a fresh quote"))),
                },
            )
            .await;
            mismatch(result.err());
            assert!(!chain.home().join("approval").exists());
            assert!(!chain.home().join("prompt").exists());
        }
        case.endpoint.close().await;
        case.provider.shutdown().await?;
        case.devnet.shutdown().await;
        Ok(())
    });
}

#[test]
fn standalone_settlement_recovers_a_completed_setup_before_first_mount() {
    use hellas_channel::work_store::{
        SetupEnd, SetupRecord, SetupStore, scan_initialized_channels,
    };
    use hellas_kernel::{CoinDelegation, Parties, PartyKeys, Side, SideTerms};

    with_buyer(async |mut case| {
        drop(case.owner);
        let options = &mut case.options;
        options.content.close().await;
        include_submissions(&mut case.devnet, kill_at(options, "setup")).await;
        case.endpoint.close().await;
        case.provider.shutdown().await?;
        options.provider_addrs.clear();
        let chain = &options.config.chain;
        let (address, setup) = retained(chain).await;
        assert_eq!(address, options.provider);
        let completed = SetupStore::open_existing(
            &options.journal_root(),
            chain.network(),
            setup,
            Side::A,
            &hellas_kernel::Secp256k1Verifier::new(),
        )
        .await?
        .into_state()
        .await;
        assert_eq!(completed.end(), Some(SetupEnd::Complete));
        assert!(
            scan_initialized_channels(&options.journal_root(), chain.network(), Side::A)
                .await?
                .is_empty()
        );

        // A second provider has a signed, staged offer, but no setup
        // book yet. Wallet-wide discovery must still return only A.
        let signer = client_settlement();
        let other = provider_identity();
        let mut offer = completed.offer().unwrap().1.offer().clone();
        offer.provider = provider_enrollment(&other);
        offer.addresses.clear();
        let node = other.transport_key().public();
        let buyer = wallet(chain, Arc::new(FRIEND.passkey()));
        let source = hellas_chain::client::RemoteLightClient::connect(
            case.devnet.light_client_url(0),
            case.devnet.proof_verifier(),
        )
        .await?;
        let funding =
            include_submissions(&mut case.devnet, buyer.fund(&source, node, CLIENT_FUNDING))
                .await?;
        let mut terms = *offer.proposal.terms();
        terms.parties = Parties::new(
            PartyKeys::new(
                CLIENT_OWNER.key().into_kernel(),
                signer.party_key(),
                CoinDelegation::Plain(signer.party_key()),
            ),
            terms.parties.get(Side::B),
        );
        terms.side[0] = SideTerms {
            cap: CLIENT_FUNDING,
            ..Default::default()
        };
        offer.proposal =
            hellas_channel::model::bundle::ChannelSetup::offer(chain.network(), funding, terms)
                .unwrap();
        let staged =
            hellas_channel::model::offer::SignedPaidOffer::sign(offer, &provider_settlement())
                .unwrap();
        buyer.stage_fixture(&staged, false).await?;
        assert_eq!(retained(chain).await, (address, setup));

        // Copying the offer and claiming its reservation still leave it
        // at revision one, before the buyer has armed the setup.
        let other_address = ProviderAddress::of(&staged.offer().provider).unwrap();
        let verifier = hellas_kernel::Secp256k1Verifier::new();
        let mut book = SetupStore::open(
            &chain.client_journals(&other_address.to_string()),
            chain.network(),
            staged.offer().proposal.setup_id(),
            Side::A,
            &verifier,
        )
        .await?;
        book.commit(
            SetupRecord::Offer {
                peer: *node.as_bytes(),
                offer: Box::new(staged.clone()),
            },
            &verifier,
        )
        .await?;
        assert_eq!(book.into_state().await.revision(), Some(1));
        assert_eq!(retained(chain).await, (address, setup));
        buyer.stage_fixture(&staged, true).await?;
        drop(buyer);
        assert_eq!(retained(chain).await, (address, setup));

        options.content = open_client_content(chain).await?;
        // The standalone CLI checks the status before it requests a close.
        assert!(
            !paid_client::channel_is_settled(
                options,
                setup,
                FRIEND.principal(),
                signer.party_key()
            )
            .await?
        );
        let closed = seal_close(&mut case.devnet, options, setup).await;
        assert_eq!(closed.setup_id, setup);
        assert_eq!(closed.client_returned, CLIENT_FUNDING);
        assert_eq!(closed.provider_payout, 0);
        options.content.close().await;
        case.devnet.shutdown().await;
        Ok(())
    });
}

#[test]
fn offline_settlement_is_independent_of_operation_and_route_lifetime() {
    with_buyer(async |mut case| {
        case.options.content.close().await;
        case.options.content = open_client_content(&case.options.config.chain).await?;
        let options = &mut case.options;
        let chain = &options.config.chain;
        let gateway = buyer_gateway(
            work_policy(),
            options,
            case.endpoint.clone(),
            case.owner.clone(),
            2,
        );
        let submit = || buyer_fetch(&gateway, "responses", BODY).try_collect::<Vec<_>>();
        let (one, two) =
            include_submissions(&mut case.devnet, async { tokio::join!(submit(), submit()) }).await;
        for response in [one, two] {
            assert!(
                response
                    .unwrap()
                    .iter()
                    .any(|event| matches!(event, WorkEvent::Output(OutputEvent::Finished { .. })))
            );
        }
        assert_eq!(case.upstream.calls(), 2);
        gateway.drain().await?;
        drop(gateway);
        assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
        let session = PaidWorkSession::open(
            options.clone(),
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionOpenMode::Retained,
            Default::default(),
        )
        .await?;
        let credited = session
            .with_state(|s| s.ledger(hellas_kernel::Side::A).credited_cumulative())
            .await?;
        assert_eq!(credited, 2 * PRICE);
        let id = release(session).await;
        drop(case.owner);
        case.endpoint.close().await;
        case.provider.shutdown().await?;
        options.provider_addrs.clear();
        options.content.close().await;
        sealing_while(
            &mut case.devnet,
            Duration::from_millis(100),
            kill_at(options, "discharge"),
        )
        .await;
        for _ in 0..2 {
            options.content = open_client_content(chain).await?;
            assert_eq!(retained(chain).await, (options.provider, id));
            let delegate = client_settlement().party_key();
            let receipt = paid_client::finalized_channel_settlement(
                options,
                id,
                FRIEND.principal(),
                delegate,
            );
            let before = receipt.await?.unwrap();
            assert_eq!(before.provider_payout, credited);
            assert_eq!(before.client_returned, CLIENT_FUNDING - credited);
            assert_eq!(settle(options, id).await, before);
            let mut wallet = buyer_wallet(chain).await;
            #[expect(clippy::disallowed_methods, reason = "check the physical discharge across both tables independently of wallet recovery")]
                let closed = sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM reservation JOIN duty ON reservation.id = duty.reservation_id
                     WHERE state = 'Closed' AND signed IS NOT NULL AND closed IS NOT NULL AND app IS NULL",
                )
                .fetch_one(&mut wallet)
                .await?;
            assert_eq!(closed, 1);
            options.content.close().await;
        }
        case.devnet.shutdown().await;
        Ok(())
    });
}

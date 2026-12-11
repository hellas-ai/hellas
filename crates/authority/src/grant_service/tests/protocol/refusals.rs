use super::*;
use hellas_fetch::HttpTrustRoots;
use hellas_fetch::http::HttpFetchRequest;
use {crate::test_support::ids, hellas_channel::test_support::actors::*};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Stranger,
    WrongApplication,
    WrongAuthorization,
    WrongProducer,
    StaleRevision,
    StaleGeneration,
    OutOfScope,
    Model,
    Origin,
    Path,
    TlsRoots,
    Headers,
    Paused,
    StaleNonce,
}
struct RefusalWorld {
    world: TestService,
    work: crate::grant_service::GrantWork,
    backend: Backend,
    request: AcceptWorkRequest,
    revision: Revision,
}
impl Case {
    async fn arrange(self, path: &std::path::Path) -> RefusalWorld {
        let mut resource = chat_resource("https://glm.test", 8);
        if self == Self::Model {
            resource.operations[0].models = Some(vec!["allowed".into()].into());
        }
        let mut allowance = Allowance::chat(ids::ALLOWANCE, FRIEND);
        use_http(&mut allowance.definition.policies[0], resource.clone());
        allowance.definition.enabled = self != Self::Paused;
        let mut node = Node::bootstrap(path)
            .with_allowance(allowance)
            .with_grant(
                ids::FRIEND_GRANT,
                Rights::new(authority(), FRIEND)
                    .allow(
                        crate::grant_service::WORK_EXECUTE,
                        crate::grant_service::allowance_resource(authority(), ids::ALLOWANCE),
                    )
                    .valid_until(UnixMillis(u64::MAX))
                    .build(),
            )
            .build()
            .await;
        if self == Self::StaleNonce {
            // A previous home of this client took nonce 2.
            let taken = node.proposal(FRIEND, ids::ALLOWANCE, 2);
            node.accept(FRIEND, ids::FRIEND_GRANT, &taken)
                .await
                .unwrap();
        }
        let mut request = node.proposal(FRIEND, ids::ALLOWANCE, 1);
        if self == Self::StaleRevision {
            let mut definition = node.store.state().grant(ids::ALLOWANCE).unwrap().clone();
            definition.revision.0 += 1;
            definition.policies[0].revision.0 += 1;
            node.store
                .configure_resource(definition.policies[0].clone(), node.now)
                .await
                .unwrap();
            node.store.define(definition, node.now).await.unwrap();
        } else if self == Self::StaleGeneration {
            node.store
                .bump_generation(ids::ALLOWANCE, node.now)
                .await
                .unwrap();
        }
        let signer = if self == Self::WrongProducer {
            STRANGER
        } else {
            FRIEND
        };
        match self {
            Self::Stranger => {
                request.authorization.channel_id = ChannelId(Digest::hash(b"unknown channel"))
            }
            Self::OutOfScope => {
                request.authorization.work_policy_digest = Digest::hash(b"ungranted policy")
            }
            Self::Origin | Self::Path | Self::TlsRoots | Self::Headers | Self::Model => {
                let mut http = HttpFetchRequest {
                    url: "https://glm.test/v1/chat/completions".into(),
                    method: "POST".into(),
                    headers: vec![
                        ("content-type".into(), "application/json".into()),
                        ("accept-encoding".into(), "identity".into()),
                    ],
                    body_base64: "eyJtYXhfdG9rZW5zIjo4fQ==".into(),
                    tls: resource.tls,
                    max_response_bytes: 4096,
                };
                match self {
                    Self::Origin => http.url = "https://other.test/v1/chat/completions".into(),
                    Self::Path => http.url = "https://glm.test/v1/other".into(),
                    Self::TlsRoots => {
                        http.tls.as_mut().unwrap().roots = HttpTrustRoots::Certificates {
                            der_base64: vec!["AQ==".into()],
                        }
                    }
                    Self::Headers => http
                        .headers
                        .push(("authorization".into(), "caller-key".into())),
                    Self::Model => {
                        use base64::Engine as _;
                        http.body_base64 = base64::engine::general_purpose::STANDARD
                            .encode(br#"{"model":"denied","max_tokens":8}"#);
                    }
                    _ => unreachable!(),
                }
                let contract = hellas_rpc::FetchContract::http().unwrap();
                let events = hellas_rpc::fetch::build_input_events_with_retention(
                    hellas_rpc::fetch::FetchTarget::Resource {
                        resource: request.authorization.resource_id,
                        operation: 0,
                    },
                    "http",
                    "fetch",
                    &serde_json::to_vec(&http).unwrap(),
                    contract.manifest_id(),
                    Assurance::ProducerSigned,
                    &signer.node_key(),
                    Retention::Ephemeral,
                )
                .unwrap();
                request.input = hellas_rpc::protocol::invocation::fetch::prepare(
                    &events,
                    &contract,
                    PROVIDER.node_key().public_key(),
                    request.input.application_policy.0.clone(),
                    [1; 32],
                )
                .unwrap();
                request.authorization.input_content =
                    hellas_rpc::ContentRef::for_bytes(&request.input.canonical_bytes().unwrap());
                request.authorization.prepared_input_digest =
                    hellas_channel::job::bound_prepared_input_digest(
                        network(),
                        request.authorization.channel_id.0,
                        &request.input,
                    )
                    .unwrap();
                request.authorization.request_commitment =
                    request.input.request.commitment().unwrap();
            }
            _ => {}
        }
        request.signature = live(&mut request.authorization, &signer.node_key());
        let revision = node.store.state().grant(ids::ALLOWANCE).unwrap().revision;
        let backend = Backend {
            signer: Arc::new(PROVIDER.node_key()),
            ..Backend::default()
        };
        let world = node.serve(backend.clone());
        let work = match self {
            Self::WrongApplication => world.work(ROOT, ids::FRIEND_GRANT).await,
            Self::WrongAuthorization => world.work(FRIEND, ids::ROOT_GRANT).await,
            _ => world.work(FRIEND, ids::FRIEND_GRANT).await,
        };
        RefusalWorld {
            world,
            work,
            backend,
            request: request.request(),
            revision,
        }
    }
}

#[tokio::test]
async fn grant_refusals_preserve_the_typed_reason() {
    use GrantRefusalCode as C;
    for (case, expected) in [
        (Case::Stranger, C::Unauthorized),
        (Case::WrongApplication, C::Unauthorized),
        (Case::WrongAuthorization, C::Unauthorized),
        (Case::WrongProducer, C::Unauthorized),
        (Case::StaleRevision, C::StaleRevision),
        (Case::StaleGeneration, C::StaleGeneration),
        (Case::OutOfScope, C::OutOfScope),
        (Case::Model, C::OutOfScope),
        (Case::Origin, C::Origin),
        (Case::Path, C::PathMethod),
        (Case::TlsRoots, C::Tls),
        (Case::Headers, C::Headers),
        (Case::Paused, C::Paused),
        (Case::StaleNonce, C::StaleNonce),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let fixture = case.arrange(directory.path()).await;

        let response =
            crate::test_support::accept_grant(&fixture.work, &fixture.request, &FRIEND.node_key())
                .await;

        if case == Case::StaleRevision {
            let Some(accept_work_response::Outcome::Refused(ref detail)) = response.outcome else {
                panic!("{case:?}: {response:?}")
            };
            assert_eq!(
                detail.grant.as_ref().unwrap().current_revision,
                fixture.revision.0
            );
        }
        let Some(accept_work_response::Outcome::Refused(ref detail)) = response.outcome else {
            panic!("{case:?}: {response:?}")
        };
        // Only a stale nonce names the provider's high-water mark, and it is
        // permanent for these bytes.
        assert_eq!(
            detail.grant.as_ref().unwrap().proposal_nonce_high_water,
            if case == Case::StaleNonce { 2 } else { 0 },
            "{case:?}"
        );
        if case == Case::StaleNonce {
            assert_eq!(detail.code, WorkRefusalCode::Invalid as i32);
        }
        assert_eq!(refusal(response), expected, "{case:?}");
        assert_eq!(fixture.backend.calls.load(Ordering::SeqCst), 0, "{case:?}");
        assert_eq!(fixture.backend.slots.available_permits(), 1, "{case:?}");
        fixture.world.service.drain().await.unwrap();
    }
}

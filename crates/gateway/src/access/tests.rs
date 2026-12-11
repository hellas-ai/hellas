use super::*;
use axum::{Router, routing::get};
use hellas_admission::Revision;
use hellas_auth::{Digest, authority::*};
use hellas_private::StoreLocation;
use tower::ServiceExt;
use {
    hellas_authority::node::GATEWAY_INVOKE, hellas_authority::node::host_resource,
    hellas_authority::test_support::common_node, hellas_authority::test_support::ids::ROOT_GRANT,
    hellas_authority::work_store::grant::NodeStore, hellas_channel::test_support::Rights,
    hellas_channel::test_support::actors::ROOT, hellas_channel::test_support::assert_err,
};

const HTTP_ACCESS: GrantId = GrantId([104; 16]);

pub(crate) struct Fixture {
    /// Keeps the authority's store alive for the fixture's lifetime.
    _root: tempfile::TempDir,
    pub(crate) access: GatewayAccess,
    admin: CredentialSecret,
    grant_revision: Revision,
}
impl Fixture {
    pub(crate) async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let authority = AuthorityId(Digest::hash(b"HTTP gateway authority"));
        let subject = ROOT.principal();
        // The authority reads the real clock, so access is valid well past the test.
        let now = hellas_channel::test_support::now();
        let administrator = common_node::admin_spec(
            authority,
            subject,
            &[(GATEWAY_INVOKE, host_resource(authority))],
            (now, UnixMillis(u64::MAX)),
            (u64::MAX, 0),
            &[],
        );
        let location = StoreLocation::for_test(root.path());
        let (store, admin) = NodeStore::bootstrap(
            &location,
            hellas_authority::model::grant::grant_network(),
            ROOT_GRANT,
            hellas_authority::test_support::common_node::approval_for(
                hellas_auth::authority::Ownership::Bootstrap {
                    root: ROOT_GRANT,
                    target: None,
                },
                administrator.clone(),
                administrator,
            ),
            None,
            now,
        )
        .await
        .unwrap();
        let node = NodeCoordinator::new(store, hellas_channel::test_support::context());
        let caller = hellas_authority::test_support::session(&node, &admin).await;
        let scope = Rights::new(authority, ROOT)
            .allow(GATEWAY_INVOKE, host_resource(authority))
            .valid_from(now)
            .valid_until(UnixMillis(u64::MAX))
            .build();
        let issued = node
            .grant(
                &caller,
                GrantCommand::Issue {
                    authorization: ROOT_GRANT,
                    id: HTTP_ACCESS,
                    spec: scope.clone(),
                },
            )
            .await
            .unwrap();
        let (_, credential) = hellas_authority::test_support::credentials::issue_one(
            &node,
            &caller,
            ROOT_GRANT,
            scope,
            CredentialHolder::Bearer,
        )
        .await
        .unwrap();
        let access = GatewayAccess::new(node, HTTP_ACCESS, credential)
            .await
            .unwrap();
        Self {
            _root: root,
            access,
            admin,
            grant_revision: issued.revision(),
        }
    }
}
fn router(access: GatewayAccess) -> Router {
    Router::new()
        .route(
            "/invoke",
            get(|headers: HeaderMap| async move {
                assert!(!headers.contains_key(header::AUTHORIZATION));
                "reached"
            }),
        )
        .layer(BearerLayer::new(access.node(), true))
}
async fn status(router: &Router, token: Option<&str>) -> StatusCode {
    let mut request = Request::builder().uri("/invoke");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, token);
    }
    router
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}
#[tokio::test]
async fn bearer_schemes_are_case_insensitive() {
    let fixture = Fixture::new().await;
    let app = router(fixture.access.clone());
    for scheme in ["Bearer", "bearer", "BEARER"] {
        assert_eq!(
            status(&app, Some(&format!("{scheme} {}", fixture.access.bearer()))).await,
            StatusCode::OK
        );
    }
}
#[tokio::test]
async fn malformed_bearers_are_unauthorized() {
    let fixture = Fixture::new().await;
    let app = router(fixture.access.clone());
    assert_eq!(status(&app, None).await, StatusCode::UNAUTHORIZED);
    for value in [
        String::new(),
        "ff".repeat(48),
        format!("{}0", fixture.access.bearer()),
        "z".repeat(96),
    ] {
        assert_eq!(
            status(&app, Some(&format!("Bearer {value}"))).await,
            StatusCode::UNAUTHORIZED
        );
    }
}
#[tokio::test]
async fn query_tokens_do_not_authenticate() {
    let fixture = Fixture::new().await;
    let request = Request::builder()
        .uri(format!("/invoke?access_token={}", fixture.access.bearer()))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router(fixture.access)
            .oneshot(request)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}
#[tokio::test]
async fn alternate_headers_do_not_authenticate() {
    let fixture = Fixture::new().await;
    let app = router(fixture.access.clone());
    for name in ["x-api-key", "cookie", "proxy-authorization"] {
        let request = Request::builder()
            .uri("/invoke")
            .header(name, format!("Bearer {}", fixture.access.bearer()))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
#[tokio::test]
async fn repeated_authorization_headers_are_unauthorized() {
    let fixture = Fixture::new().await;
    let token = format!("Bearer {}", fixture.access.bearer());
    let request = Request::builder()
        .uri("/invoke")
        .header(header::AUTHORIZATION, &token)
        .header(header::AUTHORIZATION, &token)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router(fixture.access)
            .oneshot(request)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}
#[tokio::test]
async fn gateway_access_debug_redacts_credentials() {
    let fixture = Fixture::new().await;
    assert_eq!(format!("{:?}", fixture.access), "GatewayAccess(redacted)");
}
#[tokio::test]
async fn http_admission_consults_current_authority() {
    enum Change {
        Credential,
        Grant,
    }
    for revoke in [Change::Credential, Change::Grant] {
        let fixture = Fixture::new().await;
        let node = &fixture.access.node;
        let caller = hellas_authority::test_support::session(node, &fixture.admin).await;
        let app = router(fixture.access.clone());
        let token = format!("Bearer {}", fixture.access.bearer());
        assert_eq!(status(&app, Some(&token)).await, StatusCode::OK);
        match revoke {
            Change::Credential => {
                node.revoke_credential(
                    &caller,
                    ROOT_GRANT,
                    fixture.access.credential.id(),
                    Revision(1),
                )
                .await
                .unwrap();
            }
            Change::Grant => {
                node.grant(
                    &caller,
                    GrantCommand::Revoke {
                        authorization: ROOT_GRANT,
                        id: HTTP_ACCESS,
                        expected: fixture.grant_revision,
                    },
                )
                .await
                .unwrap();
            }
        }
        assert_eq!(status(&app, Some(&token)).await, StatusCode::UNAUTHORIZED);
    }
}
#[tokio::test]
async fn administrator_credentials_cannot_be_exposed_as_http_bearers() {
    let fixture = Fixture::new().await;
    let node = &fixture.access.node;
    let caller = hellas_authority::test_support::session(node, &fixture.admin).await;
    assert_err!(
        node.authorize_gateway(&caller, ROOT_GRANT).await,
        hellas_authority::work_store::grant::NodeStoreError::Authority(AuthorityError::Denied)
    );
}

#[tokio::test]
async fn each_principal_is_admitted_under_its_own_grant() {
    use hellas_channel::test_support::actors::{FRIEND, STRANGER};
    let fixture = Fixture::new().await;
    let node = &fixture.access.node;
    let caller = hellas_authority::test_support::session(node, &fixture.admin).await;
    let authority = caller.authority();
    let scope = |actor| {
        Rights::new(authority, actor)
            .allow(GATEWAY_INVOKE, host_resource(authority))
            .valid_from(UnixMillis(1000))
            .valid_until(UnixMillis(u64::MAX))
            .build()
    };
    let bearer = async |actor| {
        let (_, credential) = hellas_authority::test_support::credentials::issue_one(
            node,
            &caller,
            ROOT_GRANT,
            scope(actor),
            CredentialHolder::Bearer,
        )
        .await
        .unwrap();
        format!(
            "Bearer {}{}",
            credential.id(),
            hellas_rpc::provenance::encode_hex(credential.expose_secret())
        )
    };
    let friend_grant = GrantId([105; 16]);
    let issued = node
        .grant(
            &caller,
            GrantCommand::Issue {
                authorization: ROOT_GRANT,
                id: friend_grant,
                spec: scope(FRIEND),
            },
        )
        .await
        .unwrap();
    let app = router(fixture.access.clone());
    let friend = bearer(FRIEND).await;
    // A bearer whose subject holds no gateway.invoke grant is refused.
    let stranger = bearer(STRANGER).await;
    assert_eq!(status(&app, Some(&friend)).await, StatusCode::OK);
    assert_eq!(
        status(&app, Some(&stranger)).await,
        StatusCode::UNAUTHORIZED
    );
    // A device-held credential never authenticates by its secret.
    let (_, held) = hellas_authority::test_support::credentials::issue_one(
        node,
        &caller,
        ROOT_GRANT,
        scope(FRIEND),
        FRIEND.holder(),
    )
    .await
    .unwrap();
    let held = format!(
        "Bearer {}{}",
        held.id(),
        hellas_rpc::provenance::encode_hex(held.expose_secret())
    );
    assert_eq!(status(&app, Some(&held)).await, StatusCode::UNAUTHORIZED);
    node.grant(
        &caller,
        GrantCommand::Revoke {
            authorization: ROOT_GRANT,
            id: friend_grant,
            expected: issued.revision(),
        },
    )
    .await
    .unwrap();
    assert_eq!(status(&app, Some(&friend)).await, StatusCode::UNAUTHORIZED);
    // The gateway's own bearer is unaffected.
    let own = format!("Bearer {}", fixture.access.bearer());
    assert_eq!(status(&app, Some(&own)).await, StatusCode::OK);
}
#[tokio::test]
async fn refusals_take_the_error_shape_of_their_path() {
    for (path, expected) in [
        (
            "/v1/messages",
            serde_json::json!({"type": "error", "error": {
                "type": "authentication_error",
                "message": "a current gateway credential is required",
            }}),
        ),
        (
            "/v1/chat/completions",
            serde_json::json!({"error": {"message": "a current gateway credential is required"}}),
        ),
    ] {
        let response = unauthorized(path);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            expected
        );
    }
}
#[tokio::test]
async fn open_listeners_admit_only_loopback_requests_without_a_bearer() {
    let fixture = Fixture::new().await;
    let bearer = format!("Bearer {}", fixture.access.bearer());
    let open = Router::new()
        .route("/invoke", get(|| async { "reached" }))
        .layer(BearerLayer::new(fixture.access.node(), false));
    for (host, extra, expected) in [
        ("127.0.0.1:8080", None, StatusCode::OK),
        ("localhost", None, StatusCode::OK),
        ("[::1]:8080", None, StatusCode::OK),
        (
            "127.0.0.1",
            Some((header::ORIGIN, "http://localhost:3000")),
            StatusCode::OK,
        ),
        (
            "127.0.0.1",
            Some((header::AUTHORIZATION, bearer.as_str())),
            StatusCode::OK,
        ),
        // DNS rebinding, cross-site pages and bad bearers are still refused.
        ("evil.example", None, StatusCode::FORBIDDEN),
        ("localhost.evil.example", None, StatusCode::FORBIDDEN),
        (
            "127.0.0.1",
            Some((header::ORIGIN, "https://evil.example")),
            StatusCode::FORBIDDEN,
        ),
        (
            "127.0.0.1",
            Some((header::ORIGIN, "null")),
            StatusCode::FORBIDDEN,
        ),
        (
            "127.0.0.1",
            Some((header::AUTHORIZATION, "Bearer nope")),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let mut request = Request::builder().uri("/invoke").header(header::HOST, host);
        if let Some((name, value)) = extra.clone() {
            request = request.header(name, value);
        }
        let response = open
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{host} {extra:?}");
    }
    // The default listener still requires a bearer from loopback.
    assert_eq!(
        status(&router(fixture.access), None).await,
        StatusCode::UNAUTHORIZED
    );
}
/// A Messages client sends its key as `x-api-key`. The gateway takes its
/// bearer there on Messages routes only, with the same check, and never
/// passes it on; elsewhere only `Authorization: Bearer` authenticates.
#[tokio::test]
async fn x_api_key_carries_the_bearer_on_messages_routes_only() {
    let fixture = Fixture::new().await;
    let reached = |headers: HeaderMap| async move {
        assert!(!headers.contains_key(header::AUTHORIZATION));
        assert!(!headers.contains_key("x-api-key"));
        "reached"
    };
    let app = Router::new()
        .route("/v1/messages", axum::routing::post(reached))
        .route("/v1/responses", axum::routing::post(reached))
        .route("/v1/chat/completions", axum::routing::post(reached))
        .layer(BearerLayer::new(fixture.access.node(), true));
    let key = fixture.access.bearer();
    let bearer = format!("Bearer {key}");
    let send = |path: &'static str, headers: Vec<(&'static str, String)>| {
        let mut request = Request::post(path);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        app.clone().oneshot(request.body(Body::empty()).unwrap())
    };
    for (path, headers, expected) in [
        (
            "/v1/messages",
            vec![("x-api-key", key.clone())],
            StatusCode::OK,
        ),
        (
            "/v1/messages",
            vec![("authorization", bearer.clone())],
            StatusCode::OK,
        ),
        (
            "/v1/responses",
            vec![("x-api-key", key.clone())],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/v1/chat/completions",
            vec![("x-api-key", key.clone())],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/v1/messages",
            vec![("x-api-key", "ff".repeat(48))],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/v1/messages",
            vec![("x-api-key", bearer.clone())],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/v1/messages",
            vec![("x-api-key", key.clone()), ("x-api-key", key.clone())],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/v1/messages",
            vec![
                ("x-api-key", key.clone()),
                ("authorization", bearer.clone()),
            ],
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let names: Vec<_> = headers.iter().map(|(name, _)| *name).collect();
        let status = send(path, headers).await.unwrap().status();
        assert_eq!(status, expected, "{path} {names:?}");
    }
}

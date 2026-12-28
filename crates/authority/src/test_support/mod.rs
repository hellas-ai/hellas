use crate::work_store::grant::NodeStore;
use hellas_admission::Revision;
use hellas_auth::authority::{GrantId, PrincipalId, UnixMillis};
use hellas_auth::{Digest, ProducerSigningKey, Signature};
use hellas_private::StoreLocation;
use hellas_rpc::*;
use std::num::NonZeroU64;
use {
    crate::model::grant::budget::*,
    crate::model::grant::records::*,
    crate::model::grant::*,
    hellas_rpc::protocol::invocation::{
        Admission, InvocationPolicy, Limits, PreparedInvocation,
        fetch::{FetchAdmission, FetchLimits, FetchRoutePolicy, SharedResource},
    },
};
tokio::task_local! {
    /// Exit this task's process, as power loss would, when bootstrap reaches
    /// the named phase ("staged" or "published"). Only a child process may set it.
    pub static BOOTSTRAP_CRASH: String;
}

pub(crate) fn bootstrap_crash_point(phase: &str) {
    if BOOTSTRAP_CRASH.try_with(|crash| crash == phase) == Ok(true) {
        std::process::exit(73);
    }
}

tokio::task_local! {
    pub static GRANT_CONTENT_TRANSFER_PAUSE: (
        std::sync::Arc<tokio::sync::Notify>,
        std::sync::Arc<tokio::sync::Notify>,
    );
}
pub(crate) async fn pause_grant_content_transfer() {
    if let Ok((entered, release)) = GRANT_CONTENT_TRANSFER_PAUSE.try_with(Clone::clone) {
        entered.notify_one();
        release.notified().await;
    }
}
pub fn pending_content(
    service: &crate::grant_service::GrantService,
    channel: ChannelId,
    work: Digest,
) -> hellas_store::content::JobContent {
    service.pending_content(channel, work).unwrap()
}

pub fn budget() -> BudgetNode {
    BudgetNode::Subject {
        pool: common_node::POOL,
        subject: principal(1).0,
    }
}
/// Authenticate a credential with a daily session by its bound node key.
pub fn signed_caller(
    authority: &hellas_auth::authority::AuthorityState,
    secret: &hellas_auth::authority::CredentialSecret,
    node_key: &ProducerSigningKey,
    now: UnixMillis,
) -> hellas_auth::authority::AuthenticatedCaller {
    let binding = hellas_auth::Digest::hash(b"test session");
    let pending = authority.begin_authentication(binding, now).unwrap();
    let proof = pending
        .challenge()
        .sign_daily(authority.authority(), binding, secret.id(), node_key)
        .unwrap();
    pending
        .complete(authority, binding, secret, &proof, now)
        .unwrap()
        .into_caller()
}
/// Authenticate a credential with a passkey session by its subject.
pub fn passkey_caller(
    authority: &hellas_auth::authority::AuthorityState,
    secret: &hellas_auth::authority::CredentialSecret,
    now: UnixMillis,
) -> hellas_auth::authority::AuthenticatedCaller {
    try_passkey_caller(authority, secret, now).unwrap()
}
pub fn try_passkey_caller(
    authority: &hellas_auth::authority::AuthorityState,
    secret: &hellas_auth::authority::CredentialSecret,
    now: UnixMillis,
) -> Result<hellas_auth::authority::AuthenticatedCaller, hellas_auth::authority::AuthorityError> {
    let subject = authority
        .credential(secret.id())
        .ok_or(hellas_auth::authority::AuthorityError::Credential)?
        .scope()
        .subject;
    let binding = hellas_auth::Digest::hash(b"test session");
    let pending = authority.begin_authentication(binding, now)?;
    let digest = pending
        .challenge()
        .proof_digest(authority.authority(), binding, secret.id())?;
    let proof = hellas_auth::authority::SessionProof::Passkey(
        hellas_auth::test_support::assertion(&passkey_of(subject), digest),
    );
    Ok(pending
        .complete(authority, binding, secret, &proof, now)?
        .into_caller())
}
/// A passkey session for `secret` through the checked node API, as its subject.
pub async fn session(
    node: &crate::node::NodeCoordinator,
    secret: &hellas_auth::authority::CredentialSecret,
) -> hellas_auth::authority::AuthenticatedCaller {
    try_session(node, secret).await.unwrap()
}
pub async fn try_session(
    node: &crate::node::NodeCoordinator,
    secret: &hellas_auth::authority::CredentialSecret,
) -> Result<hellas_auth::authority::AuthenticatedCaller, crate::work_store::grant::NodeStoreError> {
    let subject = node
        .writer()
        .await?
        .state()
        .authority()
        .credential(secret.id())
        .ok_or(hellas_auth::authority::AuthorityError::Credential)?
        .scope()
        .subject;
    node.authenticate_session(
        secret,
        crate::node::SessionKey::Passkey(&passkey_of(subject)),
    )
    .await
}
pub fn policy() -> GrantPolicy {
    let route = FetchRoutePolicy::sealed_route("http", "fetch").unwrap();
    let resource = hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"test resource"));
    GrantPolicy {
        backend_evaluator: None,
        config_change: Default::default(),
        resource,
        account: hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"test account")),
        revision: hellas_admission::Revision(1),
        name: "chat".into(),
        invocation_policy: InvocationPolicy {
            admissions: vec![Admission::Fetch {
                admission: FetchAdmission {
                    resource: Some(Box::new(SharedResource {
                        resource,
                        terms: chat_resource("https://chat.test", 8),
                    })),
                    contract: hellas_rpc::FetchContract::http().unwrap(),
                    route,
                    limits: FetchLimits {
                        max_request_body_bytes: 4096,
                        max_output_events: 64,
                        max_spool_bytes: 65_536,
                        max_encoded_result_frame: 262_144,
                        max_encoded_prepared_input: 1_048_576,
                    },
                },
            }],
            limits: Limits {
                max_upload_bytes: 1_048_576,
                max_output_bytes: 1_048_576,
                max_steps: 128,
                execution_timeout_ms: 10_000,
            },
        },
        pricing: hellas_admission::Pricing {
            revision: hellas_admission::Revision(1),
            rates: None,
        },
    }
}
pub fn definition(id: GrantId, client: PrincipalId) -> GrantDef {
    GrantDef {
        id,
        revision: Revision(1),
        policies: vec![policy()],
        budget: BudgetNode::Subject {
            pool: common_node::POOL,
            subject: client,
        },
        max_job_millis: NonZeroU64::new(60_000).unwrap(),
        enabled: true,
        allow_account_backed: true,
    }
}

/// One OpenAI chat operation at `origin` for the model "fixture", metered
/// under its profile.
pub fn chat_resource(origin: &str, max_output_tokens: u64) -> hellas_fetch::HttpResource {
    let mut operation = hellas_fetch::resource::Operation::profiled(
        "/v1/chat/completions",
        hellas_fetch::profile::Profile::OpenaiChatV1 { max_output_tokens },
        4096,
    );
    operation.max_response_bytes = 4096;
    operation.models = Some(vec!["fixture".into()].into());
    hellas_fetch::HttpResource {
        origin: origin.into(),
        tls: origin.starts_with("https:").then(|| hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        }),
        operations: vec![operation],
    }
}

/// `chat_resource` without its profile: priced per request.
pub fn unmetered_resource(origin: &str) -> hellas_fetch::HttpResource {
    let mut resource = chat_resource(origin, 8);
    resource.operations[0].profile = None;
    resource.operations[0].formats.clear();
    resource
}

/// A request for `resource`'s first operation carrying `body`, with the
/// operation's required single-value headers.
pub fn http_body(
    resource: &hellas_fetch::HttpResource,
    body: &[u8],
) -> hellas_fetch::http::HttpFetchRequest {
    use base64::Engine as _;
    let operation = &resource.operations[0];
    hellas_fetch::http::HttpFetchRequest {
        url: format!("{}{}", resource.origin, operation.path),
        method: operation.method.clone(),
        headers: operation
            .headers
            .iter()
            .filter(|rule| rule.required)
            .filter_map(|rule| match &rule.values {
                hellas_fetch::resource::HeaderValues::OneOf(values) => {
                    Some((rule.name.clone(), values[0].clone()))
                }
                _ => None,
            })
            .collect(),
        body_base64: base64::engine::general_purpose::STANDARD.encode(body),
        tls: resource.tls.clone(),
        max_response_bytes: operation.max_response_bytes,
    }
}

/// Binds every Fetch admission of `policy` to `resource`'s terms.
pub fn use_http(policy: &mut GrantPolicy, resource: hellas_fetch::HttpResource) {
    for admission in &mut policy.invocation_policy.admissions {
        if let Admission::Fetch { admission } = admission {
            admission.contract = hellas_rpc::FetchContract::http().unwrap();
            admission.resource = Some(Box::new(SharedResource {
                resource: policy.resource,
                terms: resource.clone(),
            }));
        }
    }
}
pub const JOURNAL_AUTHORIZATION: hellas_auth::authority::GrantId = GrantId([237; 16]);
pub async fn setup(
    path: &std::path::Path,
) -> (NodeStore, hellas_auth::authority::AuthenticatedCaller) {
    let (mut store, secret) = setup_with_credential(path).await;
    let application = execution_caller(&mut store, &secret, GrantId([0; 16])).await;
    (store, application)
}
pub async fn execution_caller(
    store: &mut NodeStore,
    secret: &hellas_auth::authority::CredentialSecret,
    root: GrantId,
) -> hellas_auth::authority::AuthenticatedCaller {
    let credential = execution_credential(store, secret, root).await;
    let now = store.state().now();
    signed_caller(store.state().authority(), &credential, &principal(1).1, now)
}
/// Issue principal 1's execution grant and app credential.
pub async fn execution_credential(
    store: &mut NodeStore,
    secret: &hellas_auth::authority::CredentialSecret,
    root: GrantId,
) -> hellas_auth::authority::CredentialSecret {
    use hellas_auth::authority as auth;
    let now = store.state().now();
    let administrator = passkey_caller(store.state().authority(), secret, now);
    let mut scope = store
        .state()
        .authority()
        .grant(root)
        .unwrap()
        .spec()
        .clone();
    scope.subject = principal(1).0;
    scope.permissions = [auth::Permission {
        operation: auth::OperationId::new(crate::grant_service::WORK_EXECUTE).unwrap(),
        resource: crate::grant_service::allowance_resource(scope.authority, GrantId([1; 16])),
    }]
    .into();
    scope.issuance = None;
    scope.delegation_depth = 1;
    let [secret] = credentials::issue(
        credentials::Issuer::Store(store, now),
        &administrator,
        root,
        Some(JOURNAL_AUTHORIZATION),
        scope,
    )
    .await;
    secret
}
pub async fn setup_with_credential(
    path: &std::path::Path,
) -> (NodeStore, hellas_auth::authority::CredentialSecret) {
    let (mut store, secret) = common_node::bootstrap_node_with_credential(
        path,
        network(),
        Some(hellas_channel::test_support::software_enrollment(
            2, [2; 32],
        )),
        UnixMillis(1000),
    )
    .await
    .unwrap();
    let requests = |amount| vec![Limit::new(Meter::Requests, Window::Total, amount)];
    common_node::provision(
        &mut store,
        &secret,
        (4, requests(4)),
        vec![(definition(GrantId([1; 16]), principal(1).0), requests(3), 2)],
    )
    .await;
    (store, secret)
}
pub fn proposal(
    store: &NodeStore,
    nonce: u64,
) -> (GrantJobAuthorizationV1, Signature, PreparedInvocation) {
    proposal_for(store, GrantId([1; 16]), nonce, principal(1).1)
}
/// The chat body every test proposal signs.
pub const PROPOSAL_BODY: &[u8] =
    br#"{"model":"fixture","input":"never-journal-this-body","max_tokens":8}"#;

pub fn proposal_for(
    store: &NodeStore,
    id: GrantId,
    nonce: u64,
    key: ProducerSigningKey,
) -> (GrantJobAuthorizationV1, Signature, PreparedInvocation) {
    let def = store.state().grant(id).unwrap();
    let client = channel_client(subject_of(&key));
    let channel = store.state().channel_id(id, client).unwrap();
    let environment = hellas_rpc::FetchContract::http().unwrap();
    let body =
        serde_json::to_vec(&http_body(def.policies[0].http().unwrap(), PROPOSAL_BODY)).unwrap();
    let events = hellas_rpc::fetch::build_input_events_with_retention(
        hellas_rpc::fetch::FetchTarget::Resource {
            resource: def.policies[0].resource,
            operation: 0,
        },
        "http",
        "fetch",
        &body,
        environment.manifest_id(),
        Assurance::ProducerSigned,
        &key,
        Retention::Ephemeral,
    )
    .unwrap();
    let input = hellas_rpc::protocol::invocation::fetch::prepare(
        &events,
        &environment,
        hellas_auth::PublicKey::Secp256k1(
            grant_producer(store.state().provider().unwrap())
                .unwrap()
                .to_bytes(),
        ),
        def.policies[0].invocation_policy.canonical_bytes().unwrap(),
        [nonce as u8; 32],
    )
    .unwrap();
    let a = GrantJobAuthorizationV1 {
        channel_id: channel,
        generation: store.state().generation(id).unwrap(),
        grant_id: id,
        grant_revision: def.revision,
        resource_id: def.policies[0].resource,
        resource_revision: def.policies[0].revision,
        pricing_revision: def.policies[0].pricing.revision,
        work_policy_digest: hellas_channel::job::policy_digest(
            network(),
            channel.0,
            &def.policies[0].invocation_policy,
        )
        .unwrap(),
        input_content: hellas_rpc::ContentRef::for_bytes(&input.canonical_bytes().unwrap()),
        prepared_input_digest: hellas_channel::job::bound_prepared_input_digest(
            network(),
            channel.0,
            &input,
        )
        .unwrap(),
        proposal_nonce: nonce,
        acceptance_deadline_ms: UnixMillis(2_000),
        request_commitment: input.request.commitment().unwrap(),
        environment_commitment: environment.manifest_id(),
        terminal_deadline_ms: UnixMillis(4_000),
        delivery_deadline_ms: UnixMillis(5_000),
    };
    (
        a,
        key.sign_digest(grant_work_id(network(), &a)).unwrap(),
        input,
    )
}

/// Rebase `authorization` for a service on the real clock, far enough ahead
/// that no test run passes a deadline by accident, and sign it again.
pub fn live(authorization: &mut GrantJobAuthorizationV1, key: &ProducerSigningKey) -> Signature {
    let now = hellas_channel::test_support::now().0;
    authorization.acceptance_deadline_ms = UnixMillis(now + 20_000);
    authorization.terminal_deadline_ms = UnixMillis(now + 40_000);
    authorization.delivery_deadline_ms = UnixMillis(now + 45_000);
    key.sign_digest(grant_work_id(network(), authorization))
        .unwrap()
}

pub mod common_node;

pub mod credentials;

/// An explicitly shared node store for test hosts, recovered before admission.
pub async fn content_store(root: &std::path::Path) -> hellas_store::content::DiskStore {
    let store = hellas_store::content::DiskStore::open(
        hellas_private::StoreLocation::for_test(&root.join("content")),
        vec![],
        hellas_store::content::IndexMode::Resume,
        None,
        hellas_store::content::Reservations::ram(
            hellas_channel::content::DEFAULT_MAX_STAGING_BYTES,
        ),
        false,
    )
    .await
    .unwrap();
    store.finish_recovery().await.unwrap();
    store
}

pub async fn accept_grant(
    work: &crate::grant_service::GrantWork,
    request: &hellas_rpc::pb::work::AcceptWorkRequest,
    signer: &ProducerSigningKey,
) -> hellas_rpc::pb::work::AcceptWorkResponse {
    let exporter = [7; 32];
    let (wire, chunks) = grant_upload_requests(request, signer, network(), exporter);
    if !chunks.is_empty() {
        // These policy fixtures intentionally probe canonical acceptance even
        // when upload is refused before content can be admitted.
        let _ = upload_grant_frames(
            work,
            chunks,
            hellas_wire::TransportContext {
                open_exporter: Some(exporter),
                ..Default::default()
            },
            hellas_channel::work::admission::Cancellation::new(),
        )
        .await;
    }
    work.accept(&wire).await
}

/// Drive the real generic upload stream one acknowledged frame at a time.
/// Cached objects complete on Open and require no list or payload frames.
pub async fn upload_grant_frames(
    work: &crate::grant_service::GrantWork,
    frames: Vec<hellas_rpc::pb::content::UploadRequest>,
    context: hellas_wire::TransportContext,
    cancellation: hellas_channel::work::admission::Cancellation,
) -> Result<(), hellas_wire::WireStatus> {
    use futures::StreamExt as _;
    use hellas_rpc::pb::content::upload_request::Part;
    let mut frames = frames.into_iter();
    let (send, receive) = futures::channel::mpsc::unbounded();
    send.unbounded_send(Ok(frames.next().unwrap())).unwrap();
    let mut replies = work
        .upload_stream(Box::pin(receive), context, cancellation)
        .await?;
    loop {
        let reply = replies.next().await.expect("one answer per sent frame")?;
        match frames.find(|frame| !reply.complete || matches!(frame.part, Some(Part::Open(_)))) {
            Some(frame) => send.unbounded_send(Ok(frame)).unwrap(),
            None => {
                drop(send);
                return hellas_channel::test_support::drive_upload(Ok(replies)).await;
            }
        }
    }
}

/// Raw store operations used by accounting tests; preserve the caller and simulated time.
pub async fn accept(
    store: &mut NodeStore,
    caller: &hellas_auth::authority::AuthenticatedCaller,
    request: (GrantJobAuthorizationV1, Signature, &PreparedInvocation),
    now: u64,
) -> Result<Signature, crate::work_store::grant::NodeStoreError> {
    store
        .accept(
            (caller, JOURNAL_AUTHORIZATION),
            request.0,
            request.1,
            request.2,
            &principal(2).1,
            UnixMillis(now),
        )
        .await
}
pub async fn dispatch(
    store: &mut NodeStore,
    caller: &hellas_auth::authority::AuthenticatedCaller,
    job: (ChannelId, Digest),
    now: u64,
) -> Result<(), crate::work_store::grant::NodeStoreError> {
    store
        .dispatch(
            (caller, JOURNAL_AUTHORIZATION),
            job.0,
            job.1,
            UnixMillis(now),
        )
        .await
}
pub async fn finish(
    store: &mut NodeStore,
    job: (ChannelId, Digest),
    outcome: crate::work_store::grant::GrantOutcome,
    usage: Usage,
    fault: bool,
    now: u64,
) -> Result<(), crate::work_store::grant::NodeStoreError> {
    store
        .finish(
            job.0,
            job.1,
            outcome,
            None,
            crate::model::grant::budget::UsageObservation::for_test(usage, fault),
            UnixMillis(now),
        )
        .await
}
pub fn used(store: &NodeStore, node: BudgetNode, meter: Meter) -> u64 {
    store.state().used(node, meter)
}

impl crate::work_store::grant::State {
    pub(crate) fn used(&self, node: BudgetNode, meter: Meter) -> u64 {
        self.ledger()
            .node(node.key())
            .unwrap()
            .counter(meter, Window::Total)
            .used
    }

    #[cfg(test)]
    pub(crate) fn reserved(&self, node: BudgetNode, meter: Meter) -> u64 {
        self.ledger().reserved(node.key(), meter)
    }

    #[cfg(test)]
    pub(crate) fn terminal(
        &self,
        channel: ChannelId,
        work: Digest,
    ) -> &crate::work_store::grant::GrantTerminal {
        &self
            .channel(channel)
            .unwrap()
            .job_book()
            .terminal_by_id(work)
            .unwrap()
            .outcome
    }
}

#[cfg(test)]
pub(crate) fn friend_execution() -> hellas_auth::authority::GrantSpec {
    Rights::new(authority(), actors::FRIEND)
        .allow(
            crate::grant_service::WORK_EXECUTE,
            crate::grant_service::allowance_resource(authority(), ids::ALLOWANCE),
        )
        .valid_until(UnixMillis(u64::MAX))
        .build()
}

pub async fn reopen(
    path: &std::path::Path,
    now: u64,
) -> Result<NodeStore, crate::work_store::grant::NodeStoreError> {
    let location = StoreLocation::for_test(path);
    NodeStore::open(
        &location,
        network(),
        Some(hellas_channel::test_support::software_enrollment(
            2, [2; 32],
        )),
        UnixMillis(now),
    )
    .await
}

pub use hellas_auth::{
    assert_err,
    test_support::{Actor, Rights, actors},
};
pub mod ids {
    pub use hellas_auth::test_support::ids::*;
    pub const ALLOWANCE: hellas_auth::authority::GrantId =
        hellas_auth::authority::GrantId([100; 16]);
    pub const LAPTOP_ALLOWANCE: hellas_auth::authority::GrantId =
        hellas_auth::authority::GrantId([101; 16]);
    pub const NEW_ALLOWANCE: hellas_auth::authority::GrantId =
        hellas_auth::authority::GrantId([102; 16]);
}
mod node;
pub use node::{
    Allowance, Capacity, Node, Proposal, TestNode, TestService, authority, provider_enrollment,
};

pub mod compute;

pub use hellas_channel::test_support::{
    all_files, backend, channel, channel_client, device, enrollment, grant_upload_requests, holder,
    network, node_key, passkey, passkey_of, principal, software_enrollment, subject_of, transport,
    upload_failure,
};

/// Hold the node writer to exercise cancellation and deadlines under contention.
pub async fn hold_writer(node: &crate::node::NodeCoordinator) -> impl Drop + '_ {
    node.writer().await.unwrap()
}

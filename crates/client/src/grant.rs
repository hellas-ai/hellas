//! Private grant sessions. The only clock is provider standing; no chain,
//! payment handshake, collateral, certificate or settlement is constructed.
//!
//! A grant is a provider's signed offer to a principal, delivered as an
//! access bundle. The session pins the provider's enrollment, authenticates
//! with the bundle's application credential, proposes jobs within the offer's
//! policies and verifies every result against the signed transcript bounds.
pub mod access;
pub mod access_bundle;
pub mod handshake;
pub mod link;
pub mod profile;

pub use access::{AccessClient, AccessOptions, GrantFetch, data_root, select_policy};
pub use profile::ClientProfile;

/// Lets tests stand in for a provider's acceptance.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_hook {
    pub type AcceptHook = std::sync::Arc<
        dyn Fn(
                hellas_authority::model::grant::GrantJobAuthorizationV1,
            ) -> futures::future::BoxFuture<
                'static,
                Option<hellas_rpc::pb::work::AcceptWorkResponse>,
            > + Send
            + Sync,
    >;
    tokio::task_local! {
        /// Sees each proposal before it reaches the provider; a response it
        /// returns stands in for the provider's.
        pub static ACCEPT_HOOK: AcceptHook;
    }
}
use crate::ProviderTrustAnchor;
pub use crate::{PinnedOffer, UnpinnedOffer};
use commonware_runtime::Clock as _;
use futures::{StreamExt, stream::BoxStream};
use hellas_auth::{
    Digest, ProducerSigningKey, PublicKey, Signature,
    authority::{GrantId, NodeKey, PrincipalId, UnixMillis},
};
use hellas_authority::model::grant::records::{
    check_grant_provider, grant_producer, grant_transport,
};
use hellas_kernel::NetworkId;
use hellas_private::StoreLocation;
use hellas_rpc::protocol::invocation::{
    InvocationPolicy, PreparedInvocation, output::StreamVerifier,
};
use hellas_rpc::{ContentRef, protocol::content::encode_reference};
use hellas_rpc::{
    OutputEventEnvelope, ProviderEnrollmentBundle,
    pb::work::{
        AcceptWorkRequest, AcceptWorkResponse, CancelWorkRequest, CancelWorkResponse,
        GetStandingRequest, GetStandingResponse, GrantRefusalCode, GrantTerminalMetadata,
        GrantTerminalState, StreamResultRequest, WorkRefusalCode, WorkRefused, WorkRoute,
        WorkStreamEvent, accept_work_response, cancel_work_response, get_standing_response,
        work_stream_event,
    },
};
use hellas_store::content::{LocalStore, Scope};
use hellas_wire::StreamTransport as _;
use hellas_wire::iroh::IrohTransport;
use iroh::{Endpoint, EndpointId};
use link::WorkLink;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use {
    hellas_authority::grant_service::GrantService, hellas_authority::grant_service::GrantWork,
    hellas_authority::work_store::grant::GrantChannelState,
    hellas_authority::work_store::grant::GrantClientStore,
    hellas_authority::work_store::grant::NodeStoreError,
    hellas_authority::work_store::grant::SignedResult, hellas_channel::work::PaidProgress,
};
use {
    hellas_authority::model::grant::ChannelClient, hellas_authority::model::grant::ChannelId,
    hellas_authority::model::grant::GrantJobAuthorizationV1,
    hellas_authority::model::grant::grant_work_id,
    hellas_authority::model::grant::records::GrantError,
    hellas_authority::model::grant::records::GrantPolicy,
    hellas_authority::model::grant::records::SignedOffer,
    hellas_authority::model::grant::standing::Standing,
    hellas_authority::model::grant::standing::StandingLocator,
    hellas_channel::model::work::PrivateRecord, hellas_channel::model::work::WorkResult,
    hellas_channel::model::work::decode_transcript,
};

#[derive(Debug, thiserror::Error)]
pub enum GrantClientError {
    #[error(transparent)]
    Grant(#[from] GrantError),
    #[error(transparent)]
    Store(#[from] NodeStoreError),
    #[error("grant session is closed")]
    Closed,
    #[error("grant attempt binding failed: {0}")]
    Attempt(String),
    #[error(transparent)]
    Protocol(#[from] GrantProtocolError),
    #[error(transparent)]
    Client(#[from] crate::ClientError),
    #[error(transparent)]
    Wire(#[from] hellas_wire::WireStatus),
    #[error(transparent)]
    Address(#[from] std::net::AddrParseError),
    #[error(transparent)]
    Work(#[from] hellas_channel::model::work::PaidWorkError),
    #[error(transparent)]
    Signature(#[from] hellas_auth::signature::SignatureError),
    #[error(transparent)]
    Length(#[from] std::array::TryFromSliceError),
    #[error(transparent)]
    UnknownEnum(#[from] prost::UnknownEnumValue),
    #[error(transparent)]
    FetchPayload(#[from] hellas_rpc::fetch::FetchPayloadError),
    #[error(transparent)]
    Progress(#[from] hellas_channel::work::BackendFault),
    #[error(transparent)]
    Canonical(#[from] hellas_rpc::protocol::value::CanonicalDecodeError),
    #[error(transparent)]
    Encode(#[from] hellas_rpc::DagCborEncodeError),
    #[error(transparent)]
    TransportKey(#[from] iroh::KeyParsingError),
    #[error(transparent)]
    Stream(#[from] hellas_rpc::StreamVerifyError),
    #[error(transparent)]
    Content(#[from] hellas_store::content::Error),
    #[error("grant {operation} passed its deadline")]
    Timeout { operation: &'static str },
    /// No proposal was sent, or a fresh proposal was conclusively refused and
    /// that refusal is durable. Never produced by recovery or result delivery.
    #[error("grant admission deadline expired before acceptance")]
    AdmissionExpired,
    #[error("grant refused: {}", match limit {
        Some(limit) => format!("this request does not fit the limit of {limit}"),
        None if *code == GrantRefusalCode::StaleNonce => {
            format!("StaleNonce (provider high-water {proposal_nonce_high_water})")
        }
        None => format!("{code:?} (current revision {current_revision})"),
    })]
    Refused {
        code: GrantRefusalCode,
        current_revision: u64,
        /// The provider's proposal nonce high-water mark, for `StaleNonce`.
        proposal_nonce_high_water: u64,
        /// Provider-authenticated status, without a verifiable output transcript.
        terminal: Option<Box<GrantTerminalMetadata>>,
        /// The budget limit that did not fit.
        limit: Option<hellas_authority::model::grant::budget::Limit>,
    },
    #[error("an earlier acceptance is unresolved; recover it before proposing more work")]
    RecoveryRequired,
    /// The proposal resent above the provider's high-water mark was stale
    /// too: another client is proposing on this channel.
    #[error(
        "proposal nonce {} was refused as stale after one resync: the provider's high-water mark moved from {first} to {second}",
        first.saturating_add(1)
    )]
    StaleNonce { first: u64, second: u64 },
    #[error("the acceptance deadline has not passed; lost request bodies cannot be retried yet")]
    RecoveryTooEarly,
    /// The caller stopped before the terminal and the provider confirmed the
    /// cancellation, or that the job had already ended. Its usage settles as
    /// the provider's terminal says.
    #[error("accepted grant work was cancelled by its caller")]
    Cancelled,
}
#[derive(Debug, thiserror::Error)]
pub enum GrantProtocolError {
    #[error("missing standing outcome")]
    StandingOutcome,
    #[error("pending proposal missing")]
    PendingProposal,
    #[error("acceptance changed work id")]
    AcceptanceIdentity,
    #[error("missing acceptance outcome")]
    AcceptanceOutcome,
    #[error("missing cancellation outcome")]
    CancelOutcome,
    #[error("input requires stronger assurance than the provider supplies")]
    Assurance,
    #[error("result frame exceeds signed bound")]
    FrameBound,
    #[error("expected one terminal envelope")]
    TerminalCount,
    #[error("terminal transcript exceeds signed spool bound")]
    SpoolBound,
    #[error("event after terminal")]
    AfterTerminal,
    #[error("unexpected grant stream event")]
    StreamEvent,
    #[error("stream ended without result")]
    MissingResult,
    #[error("grant refusal omitted typed details")]
    RefusalDetails,
    #[error("unspecified grant refusal")]
    UnspecifiedRefusal,
    #[error("stale-nonce refusal without a high-water mark at or above the refused nonce")]
    StaleNonce,
    #[error("stale-nonce refusal leaves no next proposal nonce")]
    NonceHeadroom,
    #[error("terminal metadata outside delivery")]
    UnexpectedTerminalMetadata,
    #[error("incoherent grant terminal metadata")]
    TerminalMetadata,
    #[error("terminal metadata belongs to another job")]
    TerminalIdentity,
    #[error("wrong prefix event kind")]
    PrefixKind,
    #[error("output exceeds its signed resource bounds")]
    OutputBound,
}

type Result<T> = std::result::Result<T, GrantClientError>;

/// A caller's durable record of the one proposal an attempt may make, so a
/// crash between proposing and acceptance is recovered, never re-proposed.
/// Sessions without one propose untracked.
pub trait ProposalJournal: Send {
    /// Record the proposal of `work` under `authorization` before it is sent.
    fn bind_proposal(
        &mut self,
        authorization: &GrantJobAuthorizationV1,
        work: Digest,
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;
    /// Replace the proposal `refused` as stale with its one resend.
    fn rebind_proposal(
        &mut self,
        refused: Digest,
        authorization: &GrantJobAuthorizationV1,
        work: Digest,
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;
    /// Record that the provider durably refused `work`.
    fn mark_rejected(
        &mut self,
        work: Digest,
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;
}
#[derive(Clone)]
pub struct GrantTarget {
    pub network: NetworkId,
    pub provider: ProviderEnrollmentBundle,
    pub grant: GrantId,
    pub generation: u64,
    pub addresses: Vec<std::net::SocketAddr>,
}
impl GrantTarget {
    #[doc(hidden)]
    pub fn from_offer(offer: &PinnedOffer) -> Result<Self> {
        let offer = offer.offer();
        Ok(Self {
            network: offer.network,
            provider: offer.provider.clone(),
            grant: offer.grant.id,
            generation: offer.generation,
            addresses: offer
                .addresses
                .iter()
                .map(|a| a.parse().map_err(GrantClientError::from))
                .collect::<Result<_>>()?,
        })
    }
}
impl GrantTarget {
    fn resolve_transport(
        &self,
        transport: &GrantTransport,
        trust: &ProviderTrustAnchor,
        application: &Arc<ClientProfile>,
        signer: &Arc<ProducerSigningKey>,
        context: &Arc<commonware_runtime::tokio::Context>,
    ) -> Result<SessionTransport> {
        trust
            .verify_enrollment(&self.provider)
            .map_err(GrantClientError::from)?;
        check_grant_provider(&self.provider)?;
        match transport {
            GrantTransport::Local(service) => Ok(SessionTransport::Local {
                service: service.clone(),
                application: application.clone(),
                signer: signer.clone(),
            }),
            GrantTransport::Remote(endpoint) => {
                let link = WorkLink::new(
                    EndpointId::from_bytes(&grant_transport(&self.provider)?)
                        .map_err(GrantClientError::from)?,
                    self.addresses.clone(),
                    endpoint.clone(),
                    trust.clone(),
                    context.clone(),
                )
                .with_application(application.clone(), signer.clone());
                link.require_producer(self.provider.genesis.statement.producer_public_key)
                    .map_err(GrantClientError::from)?;
                Ok(SessionTransport::Remote(Box::new(link)))
            }
        }
    }
    /// Discover an allowance using an explicit application and pinned enrollment.
    /// Open authenticates the provider before the stable locator is disclosed.
    /// `client` is the principal the application credential acts for; `signer`
    /// is the node key that credential is bound to.
    #[expect(
        clippy::too_many_arguments,
        reason = "discovery before any session exists"
    )]
    pub async fn discover(
        &self,
        client: PrincipalId,
        signer: &ProducerSigningKey,
        transport: &GrantTransport,
        trust: &ProviderTrustAnchor,
        application: &Arc<ClientProfile>,
        context: &commonware_runtime::tokio::Context,
        timeout: Duration,
    ) -> Result<PinnedOffer> {
        let client = ChannelClient {
            principal: client,
            node: NodeKey::from_public_key(signer.public_key())
                .map_err(|_| GrantError::UnsupportedKey)?,
        };
        let transport = self.resolve_transport(
            transport,
            trust,
            application,
            &Arc::new(signer.clone()),
            &Arc::new(commonware_runtime::Supervisor::child(context, "work_link")),
        )?;
        let deadline = context.current() + timeout;
        let link = transport.connect(context, deadline, timeout).await?;
        let (standing, _) =
            GrantSession::query_standing(self, client, context, deadline, &link).await?;
        UnpinnedOffer::decode(&standing.offer.encode()?, standing.now)
            .and_then(|offer| offer.pin(trust))
            .map_err(GrantClientError::from)
    }
}
#[derive(Clone)]
pub struct GrantSessionOptions {
    pub target: PinnedOffer,
    /// The principal the application credential acts for.
    pub principal: PrincipalId,
    /// The node key the application credential is bound to; it signs every job.
    pub signer: Arc<ProducerSigningKey>,
    pub application: Arc<ClientProfile>,
    pub journal_root: StoreLocation,
    /// Bounds connection/control calls and terminal-delivery grace.
    /// Compilation and result waits are bounded only by signed job terms.
    pub control_timeout: Duration,
    /// The runtime the session's calls and deliveries are timed on.
    pub context: Arc<commonware_runtime::tokio::Context>,
}
impl GrantSessionOptions {
    pub async fn current_invocation_policy(
        &self,
        resource: hellas_auth::authority::ResourceId,
        transport: &GrantTransport,
    ) -> Result<InvocationPolicy> {
        let offer = GrantTarget::from_offer(&self.target)?
            .discover(
                self.principal,
                &self.signer,
                transport,
                self.target.trust(),
                &self.application,
                &self.context,
                self.control_timeout,
            )
            .await?;
        offer
            .offer()
            .grant
            .policies
            .iter()
            .find(|policy| policy.resource == resource)
            .map(|policy| policy.invocation_policy.clone())
            .ok_or_else(|| GrantError::OutOfScope.into())
    }

    /// Authenticate an existing access credential to read content in the credential's authorized closure.
    pub async fn model_content(
        &self,
        node: iroh::EndpointId,
        transport: &GrantTransport,
    ) -> anyhow::Result<hellas_store::content::RemoteStore<IrohTransport>> {
        let target = GrantTarget::from_offer(&self.target)?;
        anyhow::ensure!(
            crate::ProviderAddress::of(&target.provider)?.node == node,
            "catalog and access offer name different providers"
        );
        let session = target.resolve_transport(
            transport,
            self.target.trust(),
            &self.application,
            &self.signer,
            &self.context,
        )?;
        let SessionTransport::Remote(link) = session else {
            anyhow::bail!("model content requires a remote provider")
        };
        let connection = control_call(
            &self.context,
            "Work/Open",
            self.context.current() + self.control_timeout,
            link.work_for(Duration::ZERO),
        )
        .await??
        .0;
        Ok(hellas_store::content::RemoteStore::new(
            connection,
            hellas_store::content::Reservations::ram(
                hellas_channel::content::DEFAULT_MAX_STAGING_BYTES,
            ),
        )
        .reuse_read_manifest())
    }
}
/// A session borrows its transport: whoever binds the remote endpoint closes
/// it, and whoever builds the local service shuts it down, after the session
/// has shut down.
#[derive(Clone)]
pub enum GrantTransport {
    Remote(Endpoint),
    Local(Box<GrantService>),
}
/// Bind a client endpoint for `GrantTransport::Remote`.
pub async fn bind_endpoint(
    key: iroh::SecretKey,
) -> std::result::Result<Endpoint, iroh::endpoint::BindError> {
    Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(key)
        .bind()
        .await
}

enum SessionTransport {
    Remote(Box<WorkLink>),
    Local {
        service: Box<GrantService>,
        application: Arc<ClientProfile>,
        signer: Arc<ProducerSigningKey>,
    },
    Closed,
}
/// One control call, bounded by the `deadline` of the operation it serves.
async fn control_call<T>(
    context: &commonware_runtime::tokio::Context,
    operation: &'static str,
    deadline: SystemTime,
    call: impl Future<Output = T>,
) -> Result<T> {
    tokio::select! {
        result = call => Ok(result),
        () = context.sleep_until(deadline) => Err(GrantClientError::Timeout { operation }),
    }
}

impl SessionTransport {
    /// The remote session lasts at least `need` unless a fresh one cannot.
    async fn connect(
        &self,
        context: &commonware_runtime::tokio::Context,
        deadline: SystemTime,
        need: Duration,
    ) -> Result<Link> {
        control_call(context, "Work/Open", deadline, async {
            match self {
                Self::Remote(link) => {
                    let (transport, expires) =
                        link.work_for(need).await.map_err(GrantClientError::from)?;
                    Ok(Link::Remote(transport, expires))
                }
                Self::Local {
                    service,
                    application,
                    signer,
                } => {
                    let caller = service
                        .node()
                        .authenticate_session(
                            &application.credential,
                            hellas_authority::node::SessionKey::Node(signer),
                        )
                        .await?;
                    if caller.authority() != application.authority {
                        return Err(GrantError::Audience.into());
                    }
                    let work = service.for_caller(caller, application.authorization);
                    let exporter = rand::random();
                    let cancellation = hellas_channel::work::admission::Cancellation::new();
                    let context = hellas_wire::TransportContext {
                        open_exporter: Some(exporter),
                        ..Default::default()
                    };
                    let (left, right) =
                        tokio::io::duplex(hellas_wire::transport::DEFAULT_STREAM_WINDOW as usize);
                    let client = hellas_wire::local::transport(
                        left,
                        hellas_wire::mux::Role::Client,
                        context.clone(),
                    )
                    .map_err(|error| {
                        GrantClientError::Client(crate::ClientError::source(
                            "native content transport",
                            error,
                        ))
                    })?;
                    let server = hellas_wire::local::transport(
                        right,
                        hellas_wire::mux::Role::Server,
                        context,
                    )
                    .map_err(|error| {
                        GrantClientError::Client(crate::ClientError::source(
                            "native content transport",
                            error,
                        ))
                    })?;
                    let endpoint = work.clone();
                    let stopped = cancellation.clone();
                    tokio::spawn(async move {
                        while let Ok(Some(mut inbound)) = server.accept().await {
                            use hellas_wire::{MethodMarker, Stream};
                            if inbound.method_id != hellas_rpc::services::content::Upload::METHOD_ID
                            {
                                inbound.stream.reset(hellas_wire::WireCode::Unimplemented);
                                continue;
                            }
                            let context = inbound.context.clone();
                            let endpoint = endpoint.clone();
                            let stopped = stopped.clone();
                            tokio::spawn(async move {
                                let _ = hellas_rpc::call::dispatch_bidi_streaming::<
                                    hellas_wire::mux::MuxTransport,
                                    hellas_rpc::services::content::Upload,
                                    _,
                                    _,
                                    _,
                                >(
                                    inbound, |requests| async move {
                                    endpoint
                                        .upload_stream(Box::pin(requests), context, stopped)
                                        .await
                                }
                                )
                                .await;
                            });
                        }
                        stopped.cancel();
                    });
                    Ok(Link::Local(Box::new(work), exporter, client, cancellation))
                }
                Self::Closed => Err(GrantClientError::Closed),
            }
        })
        .await?
    }
}
/// Resolve local input bytes and their closure before obtaining admission time.
struct PreparedUpload {
    bytes: Vec<u8>,
    reference: ContentRef,
    manifest: Vec<u8>,
    root: Option<Vec<u8>>,
    objects: Vec<ContentRef>,
    hints: hellas_store::content::SourceHints,
}
impl PreparedUpload {
    async fn new(
        input: &PreparedInvocation,
        content: &(LocalStore, Scope),
        hints: hellas_store::content::SourceHints,
    ) -> Result<Self> {
        let bytes = input.canonical_bytes()?;
        let reference = ContentRef::for_bytes(&bytes);
        let manifest = input.manifest();
        let policy = InvocationPolicy::from_canonical_bytes(input.application_policy.as_bytes())?;
        let root = if manifest.model().is_none() {
            None
        } else {
            Some(
                hellas_channel::content::root(&content.0, &content.1, manifest.root())
                    .await?
                    .to_vec(),
            )
        };
        let objects = hellas_channel::job::content_closure(
            &policy,
            manifest,
            root.as_deref().unwrap_or_default(),
            reference,
        )?;
        Ok(Self {
            bytes,
            reference,
            manifest: manifest.canonical_bytes(),
            root,
            objects,
            hints,
        })
    }
}
enum Link {
    /// The host closes the connection, and cancels its work, when the
    /// authenticated session expires.
    Remote(IrohTransport, Option<SystemTime>),
    Local(
        Box<GrantWork>,
        [u8; 32],
        hellas_wire::mux::MuxTransport,
        hellas_channel::work::admission::Cancellation,
    ),
}
impl Drop for Link {
    fn drop(&mut self) {
        if let Self::Local(_, _, _, cancellation) = self {
            cancellation.cancel();
        }
    }
}
impl Link {
    fn expires(&self) -> Option<SystemTime> {
        match self {
            Self::Remote(_, expires) => *expires,
            Self::Local(_, _, _, _) => None,
        }
    }
    async fn standing(&self, request: GetStandingRequest) -> Result<GetStandingResponse> {
        match self {
            Self::Remote(t, _) => hellas_rpc::services::work::WorkClientImpl::new(
                IrohTransport::new(t.connection().clone()),
            )
            .get_standing(request)
            .await
            .map_err(GrantClientError::from),
            Self::Local(s, _, _, _) => Ok(s.standing(&request).await),
        }
    }
    async fn accept(
        &self,
        request: AcceptWorkRequest,
        work: Digest,
        input: Option<(&PreparedUpload, &(LocalStore, Scope))>,
        signer: &ProducerSigningKey,
    ) -> Result<AcceptWorkResponse> {
        #[cfg(feature = "test-support")]
        if let Ok(hook) = test_hook::ACCEPT_HOOK.try_with(Clone::clone)
            && let Some(response) =
                hook(GrantJobAuthorizationV1::decode(&request.authorization)?).await
        {
            return Ok(response);
        }
        if let Some((input, content)) = input {
            let (exporter, transport) = match self {
                Self::Remote(transport, _) => (
                    transport
                        .context()
                        .open_exporter
                        .ok_or(GrantError::Signature)?,
                    None,
                ),
                Self::Local(_, exporter, transport, _) => (*exporter, Some(transport.clone())),
            };
            let mut opening = hellas_rpc::pb::content::WorkOpening {
                signed_opening: prost::Message::encode_to_vec(&request),
                manifest: input.manifest.clone(),
                root: input.root.as_ref().map(|bytes| {
                    let object = ContentRef::for_bytes(bytes);
                    hellas_rpc::pb::content::ContentRef {
                        id: object.id().as_bytes().to_vec(),
                        bytes: object.bytes(),
                    }
                }),
                binding_signature: vec![],
            };
            opening.binding_signature = signer
                .sign_digest(hellas_channel::job::opening_digest(&opening, &exporter))?
                .bytes()
                .to_vec();
            let authorization = GrantJobAuthorizationV1::decode(&request.authorization)?;
            let scope = Scope::work(
                hellas_store::content::JobId {
                    channel: authorization.channel_id.0,
                    id: work,
                },
                input.objects.clone(),
                0,
            );
            let first = input
                .root
                .as_ref()
                .map(|bytes| ContentRef::for_bytes(bytes))
                .unwrap_or(input.reference);
            // Both native and remote use the same RemoteStore transfer helper.
            macro_rules! transfer {
                ($transport:expr) => {{
                    let remote =
                        hellas_store::content::RemoteStore::new($transport, content.0.ram_pool())
                            .with_opening(opening)
                            .with_source_hints(&input.hints);
                    let transferred: std::result::Result<(), hellas_store::content::Error> =
                        async {
                            for object in std::iter::once(first).chain(
                                input
                                    .objects
                                    .iter()
                                    .copied()
                                    .filter(|object| *object != first),
                            ) {
                                let reader = if object == input.reference {
                                    Some(hellas_store::content::VerifiedReader::Memory(
                                        std::io::Cursor::new(input.bytes.clone().into()),
                                    ))
                                } else {
                                    content.0.open_verified(&content.1, object, None).await?
                                };
                                remote.upload_reader(&scope, object, None, reader).await?;
                            }
                            remote.finish_uploads().await
                        }
                        .await;
                    transferred
                }};
            }
            let transferred = match self {
                Self::Remote(remote, _) => {
                    transfer!(IrohTransport::new(remote.connection().clone()))
                }
                Self::Local(_, _, _, _) => transfer!(transport.ok_or(GrantError::Malformed)?),
            };
            if let Err(error) = transferred {
                // A lost acceptance ACK can outlive its ephemeral upload scope.
                // Recover the durable co-signature or a current policy refusal.
                // Missing upload content is Malformed; preserve the transfer error
                // in that case so an interrupted upload stays resumable.
                let response = self.accept_existing(request.clone()).await?;
                if matches!(
                    &response.outcome,
                    Some(accept_work_response::Outcome::Accepted(_))
                ) || matches!(
                    &response.outcome,
                    Some(accept_work_response::Outcome::Refused(refusal))
                        if refusal.grant.as_ref()
                            .and_then(|grant| GrantRefusalCode::try_from(grant.code).ok())
                            .is_some_and(|code| code != GrantRefusalCode::Malformed)
                ) {
                    return Ok(response);
                }
                return Err(error.into());
            }
        }
        self.accept_existing(request).await
    }
    async fn accept_existing(&self, request: AcceptWorkRequest) -> Result<AcceptWorkResponse> {
        match self {
            Self::Remote(t, _) => hellas_rpc::services::work::WorkClientImpl::new(
                IrohTransport::new(t.connection().clone()),
            )
            .accept_work(request)
            .await
            .map_err(GrantClientError::from),
            Self::Local(s, _, _, _) => Ok(s.accept(&request).await),
        }
    }
    async fn cancel(&self, request: CancelWorkRequest) -> Result<CancelWorkResponse> {
        match self {
            Self::Remote(t, _) => hellas_rpc::services::work::WorkClientImpl::new(
                IrohTransport::new(t.connection().clone()),
            )
            .cancel_work(request)
            .await
            .map_err(GrantClientError::from),
            Self::Local(s, _, _, _) => Ok(s.cancel(&request).await),
        }
    }
    async fn stream(
        &self,
        request: StreamResultRequest,
    ) -> Result<BoxStream<'static, Result<WorkStreamEvent>>> {
        match self {
            Self::Remote(t, _) => {
                let mut stream = hellas_rpc::services::work::WorkClientImpl::new(
                    IrohTransport::new(t.connection().clone()),
                )
                .stream_result(request)
                .await
                .map_err(GrantClientError::from)?;
                Ok(Box::pin(async_stream::stream! {
                    while let Some(event) = stream.next().await { yield event.map_err(GrantClientError::from); }
                    if let Err(error) = stream.finish() { yield Err(GrantClientError::from(error)); }
                }))
            }
            Self::Local(s, _, _, _) => Ok(Box::pin(
                s.stream(request)
                    .map(|event| event.map_err(GrantClientError::from)),
            )),
        }
    }
}
pub struct GrantWorkResult {
    pub work_id: Digest,
    /// Provider co-signature over the accepted work identity.
    pub acceptance_signature: Signature,
    pub result: WorkResult,
    /// The verified signed transcript; `result.transcript_content` names
    /// its canonical encoding.
    pub events: Vec<OutputEventEnvelope>,
    pub output: hellas_rpc::protocol::invocation::output::InvocationOutput,
    pub provider_key: PublicKey,
    /// Provider signature over the channel-bound result.
    pub result_signature: Signature,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    None,
    Accepted(Digest),
    Refused(Digest),
}

#[derive(Clone, Copy)]
enum GrantSelection<'a> {
    Name(&'a str),
    Resource(hellas_auth::authority::ResourceId),
}

#[derive(Clone)]
struct PendingUpload {
    body: PreparedInvocation,
    content: (LocalStore, Scope),
    hints: hellas_store::content::SourceHints,
}

pub struct GrantSession {
    options: GrantSessionOptions,
    transport: SessionTransport,
    target: GrantTarget,
    offer: SignedOffer,
    store: GrantClientStore,
    observed: UnixMillis,
    standing_now: UnixMillis,
    /// When `observed` arrived, on the session's clock.
    observed_at: SystemTime,
    pending_body: std::collections::BTreeMap<Digest, PendingUpload>,
}
impl GrantSession {
    pub fn reusable_with(&self, options: &GrantSessionOptions) -> bool {
        let old = self.options.target.trust();
        let next = options.target.trust();
        let application = &self.options.application;
        self.store.channel().generation >= options.target.offer().generation
            && self.options.journal_root == options.journal_root
            && old.expected_genesis == next.expected_genesis
            && old.required_assurance == next.required_assurance
            && old.policy() == next.policy()
            && application.authority == options.application.authority
            && application.authorization == options.application.authorization
            && application.credential.id() == options.application.credential.id()
            && application.credential.expose_secret()
                == options.application.credential.expose_secret()
    }
    /// The network and provider this session's offer names.
    pub fn network(&self) -> NetworkId {
        self.target.network
    }
    pub fn provider(&self) -> Result<crate::ProviderAddress> {
        Ok(crate::ProviderAddress::of(&self.target.provider)?)
    }
    pub async fn open(options: GrantSessionOptions, transport: GrantTransport) -> Result<Self> {
        if options.control_timeout.is_zero() {
            return Err(GrantError::Signature.into());
        }
        let client = ChannelClient {
            principal: options.principal,
            node: NodeKey::from_public_key(options.signer.public_key())
                .map_err(|_| GrantError::UnsupportedKey)?,
        };
        let target = GrantTarget::from_offer(&options.target)?;
        let context = &options.context;
        let deadline = context.current() + options.control_timeout;
        let transport = target.resolve_transport(
            &transport,
            options.target.trust(),
            &options.application,
            &options.signer,
            context,
        )?;
        let link = transport
            .connect(context, deadline, options.control_timeout)
            .await?;
        let (standing, observed_at) =
            Self::query_standing(&target, client, context, deadline, &link).await?;
        let offer = standing.offer;
        let channel = offer.offer().channel(client);
        let path = options
            .journal_root
            .child(hex::encode(channel.0.as_bytes()));
        let store = GrantClientStore::open(
            &path,
            target.network,
            target.provider.clone(),
            GrantChannelState {
                id: channel,
                grant: target.grant,
                generation: offer.offer().generation,
                client,
            },
            standing.now,
        )
        .await?;
        Ok(Self {
            options,
            transport,
            target,
            offer,
            store,
            observed: standing.now,
            standing_now: standing.now,
            observed_at,
            pending_body: Default::default(),
        })
    }
    pub fn offer(&self) -> &SignedOffer {
        &self.offer
    }
    pub fn context(&self) -> &Arc<commonware_runtime::tokio::Context> {
        &self.options.context
    }
    pub fn store(&self) -> &GrantClientStore {
        &self.store
    }
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn store_mut(&mut self) -> &mut GrantClientStore {
        &mut self.store
    }
    /// The provider's time at its last standing.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn standing_now(&self) -> UnixMillis {
        self.standing_now
    }
    /// The provider's time: its last standing plus what has passed since on
    /// this session's clock. A clock set back adds nothing.
    #[doc(hidden)]
    pub fn now(&self) -> UnixMillis {
        let elapsed = self
            .options
            .context
            .current()
            .duration_since(self.observed_at)
            .unwrap_or(Duration::ZERO);
        UnixMillis(
            self.observed
                .0
                .saturating_add(elapsed.as_millis().min(u128::from(u64::MAX)) as u64),
        )
        .max(self.store.now())
    }
    async fn link(&self, deadline: SystemTime) -> Result<Link> {
        self.transport
            .connect(
                &self.options.context,
                deadline,
                self.options.control_timeout,
            )
            .await
    }
    async fn query_standing(
        target: &GrantTarget,
        client: ChannelClient,
        context: &commonware_runtime::tokio::Context,
        deadline: SystemTime,
        link: &Link,
    ) -> Result<(Standing, SystemTime)> {
        let locator = StandingLocator {
            provider: target.provider.content_id(),
            grant: target.grant,
            client,
            generation: target.generation,
        };
        let request = GetStandingRequest {
            route: Some(WorkRoute::grant(locator.channel(target.network).0)),
            locator: locator.encode().to_vec(),
        };
        let response = control_call(
            context,
            "Work/GetStanding",
            deadline,
            link.standing(request),
        )
        .await??;
        let observed_at = context.current();
        let bytes = match response.outcome {
            Some(get_standing_response::Outcome::Standing(bytes)) => bytes,
            Some(get_standing_response::Outcome::Refused(refusal)) => {
                return Err(refusal_error(&refusal, None)?);
            }
            None => return Err(GrantProtocolError::StandingOutcome.into()),
        };
        // Fresh TLS-bound status supplies the provider's monotone clock. The
        // client does not extend a grant by substituting its own wall clock.
        let standing = Standing::decode(&bytes, UnixMillis(0))?;
        let offer = standing.offer.offer();
        if offer.provider != target.provider
            || offer.network != target.network
            || offer.grant.id != target.grant
            || offer.generation < target.generation
            || offer.valid_until <= standing.now
        {
            return Err(GrantError::Audience.into());
        }
        Ok((standing, observed_at))
    }
    pub async fn refresh(&mut self) -> Result<Standing> {
        let deadline = self.options.context.current() + self.options.control_timeout;
        let link = self.link(deadline).await?;
        self.refresh_on(&link, deadline).await
    }
    async fn refresh_on(&mut self, link: &Link, deadline: SystemTime) -> Result<Standing> {
        let (standing, observed_at) = Self::query_standing(
            &self.target,
            self.store.channel().client,
            &self.options.context,
            deadline,
            link,
        )
        .await?;
        if standing.offer.offer().channel(self.store.channel().client) != self.store.channel().id {
            return Err(GrantError::Generation.into());
        }
        if standing.offer.offer().grant.revision < self.offer.offer().grant.revision {
            return Err(GrantError::Revision(self.offer.offer().grant.revision).into());
        }
        self.observed = standing.now.max(self.store.now());
        self.standing_now = standing.now;
        self.observed_at = observed_at;
        self.offer = standing.offer.clone();
        self.store.tick(self.now()).await?;
        Ok(standing)
    }
    /// Resolve only the existing proposal, without executing a replacement.
    /// When the body was lost, an accepted proof reports Accepted with no output.
    pub async fn recover(&mut self) -> Result<Recovery> {
        self.recover_tracked(None).await
    }
    pub async fn recover_tracked(
        &mut self,
        tracker: Option<&mut (dyn ProposalJournal + '_)>,
    ) -> Result<Recovery> {
        let Some(id) = self.store.book().pending_proposal() else {
            return Ok(Recovery::None);
        };
        let job = self
            .store
            .book()
            .job_by_id(id)
            .ok_or(GrantProtocolError::PendingProposal)?;
        let a = *job.authorization();
        let signature = job.client_signature();
        let prepared = self.pending_body.get(&id).cloned();
        let prepared = match prepared {
            Some(PendingUpload {
                body,
                content,
                hints,
            }) => Some((PreparedUpload::new(&body, &content, hints).await?, content)),
            None => None,
        };
        let probe = prepared.is_none();
        let deadline = self.options.context.current() + self.options.control_timeout;
        let link = self.link(deadline).await?;
        if probe {
            self.refresh_on(&link, deadline).await?;
            if self.now() <= a.acceptance_deadline_ms {
                return Err(GrantClientError::RecoveryTooEarly);
            }
        }
        let request = AcceptWorkRequest {
            route: Some(WorkRoute::grant(a.channel_id.0)),
            authorization: a.encode(),
            client_signature: signature.bytes().to_vec(),
            prepared_input: prepared
                .as_ref()
                .map(|_| encode_reference(a.input_content))
                .unwrap_or_default(),
        };
        let response = control_call(
            &self.options.context,
            "Work/AcceptWork recovery",
            self.options.context.current() + self.options.control_timeout,
            link.accept(
                request,
                id,
                prepared.as_ref().map(|(input, content)| (input, content)),
                &self.options.signer,
            ),
        )
        .await??;
        match self.apply_acceptance(id, response, probe, tracker).await {
            Ok(()) => Ok(Recovery::Accepted(id)),
            Err(error @ GrantClientError::Refused { .. }) => {
                if self.store.book().pending_proposal().is_none() {
                    Ok(Recovery::Refused(id))
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }
    async fn apply_acceptance(
        &mut self,
        id: Digest,
        response: AcceptWorkResponse,
        probe: bool,
        tracker: Option<&mut (dyn ProposalJournal + '_)>,
    ) -> Result<()> {
        match response.outcome {
            Some(accept_work_response::Outcome::Accepted(accepted)) => {
                if accepted.work_id != id.as_bytes() {
                    return Err(GrantProtocolError::AcceptanceIdentity.into());
                }
                let signature = Signature::Secp256k1(
                    accepted
                        .provider_signature
                        .as_slice()
                        .try_into()
                        .map_err(GrantClientError::from)?,
                );
                self.store.accepted(id, signature, self.now()).await?;
                self.pending_body.remove(&id);
                Ok(())
            }
            Some(accept_work_response::Outcome::Refused(refusal)) => {
                let error = refusal_error(&refusal, None)?;
                let conclusive = matches!(
                    WorkRefusalCode::try_from(refusal.code),
                    Ok(WorkRefusalCode::Invalid
                        | WorkRefusalCode::Expired
                        | WorkRefusalCode::Declined)
                );
                let malformed_probe = probe
                    && matches!(
                        error,
                        GrantClientError::Refused {
                            code: GrantRefusalCode::Malformed,
                            ..
                        }
                    );
                if conclusive && !malformed_probe {
                    self.pending_body.remove(&id);
                    if let Some(tracker) = tracker {
                        tracker
                            .mark_rejected(id)
                            .map_err(|error| GrantClientError::Attempt(error.to_string()))?;
                    }
                    self.store.refused(id, self.now()).await?;
                }
                Err(error)
            }
            None => Err(GrantProtocolError::AcceptanceOutcome.into()),
        }
    }
    /// Finish a journal transition for a refusal already durably recorded by
    /// the caller's attempt, without contacting the provider again.
    pub async fn resolve_recorded_refusal(&mut self, work: Digest) -> Result<()> {
        let pending = self.store.book().pending_proposal();
        if pending.is_some_and(|id| id != work)
            || self
                .store
                .book()
                .job_by_id(work)
                .is_some_and(|job| job.phase() != hellas_channel::work_store::JobPhase::HalfSigned)
        {
            return Err(GrantProtocolError::AcceptanceIdentity.into());
        }
        if pending == Some(work) {
            self.pending_body.remove(&work);
            self.store.refused(work, self.now()).await?;
        }
        Ok(())
    }
    /// Mark proposal persistence before cancellation could abandon its recovery.
    pub async fn run(
        &mut self,
        policy_name: &str,
        input: PreparedInvocation,
        content: &(LocalStore, Scope),
        progress: Option<PaidProgress>,
        accepted: Option<crate::work::Accepted>,
        proposed: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<GrantWorkResult> {
        self.run_selected(
            GrantSelection::Name(policy_name),
            input,
            content,
            progress,
            accepted,
            proposed,
            None,
        )
        .await
    }

    pub fn assurance(&self) -> hellas_rpc::Assurance {
        self.options
            .target
            .offer()
            .provider
            .genesis
            .statement
            .root_kind
            .assurance()
    }

    pub fn execution_signer(&self) -> &ProducerSigningKey {
        &self.options.signer
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_selected(
        &mut self,
        selection: GrantSelection<'_>,
        input: PreparedInvocation,
        content: &(LocalStore, Scope),
        progress: Option<PaidProgress>,
        accepted: Option<crate::work::Accepted>,
        proposed: Option<&std::sync::atomic::AtomicBool>,
        tracker: Option<&mut (dyn ProposalJournal + '_)>,
    ) -> Result<GrantWorkResult> {
        let delivery = self
            .propose_selected(
                selection,
                input,
                content,
                &Default::default(),
                proposed,
                tracker,
            )
            .await?;
        let completed = delivery.collect(progress, accepted, None).await?;
        self.complete(completed).await
    }

    pub async fn propose_resource(
        &mut self,
        resource: hellas_auth::authority::ResourceId,
        input: PreparedInvocation,
        content: &(LocalStore, Scope),
        hints: &hellas_store::content::SourceHints,
        proposed: Option<&std::sync::atomic::AtomicBool>,
        tracker: Option<&mut (dyn ProposalJournal + '_)>,
    ) -> Result<GrantDelivery> {
        self.propose_selected(
            GrantSelection::Resource(resource),
            input,
            content,
            hints,
            proposed,
            tracker,
        )
        .await
    }

    async fn propose_selected(
        &mut self,
        selection: GrantSelection<'_>,
        input: PreparedInvocation,
        content: &(LocalStore, Scope),
        hints: &hellas_store::content::SourceHints,
        proposed: Option<&std::sync::atomic::AtomicBool>,
        tracker: Option<&mut (dyn ProposalJournal + '_)>,
    ) -> Result<GrantDelivery> {
        let (policy, id, link, finish_by) = self
            .admit(selection, &input, content, hints, proposed, tracker)
            .await?;
        let acceptance_signature = self
            .store
            .book()
            .job_by_id(id)
            .and_then(|job| job.provider_signature())
            .ok_or(GrantProtocolError::AcceptanceIdentity)?;
        let facts = self
            .store
            .accepted_facts(id, &policy.invocation_policy, &input)?;
        Ok(GrantDelivery {
            facts,
            policy,
            id,
            link,
            finish_by,
            acceptance_signature,
            input,
            channel: self.store.channel().id,
            target: self.target.clone(),
            context: self.options.context.clone(),
            control_timeout: self.options.control_timeout,
        })
    }

    pub async fn complete(&mut self, completed: GrantCollected) -> Result<GrantWorkResult> {
        let GrantCollected {
            facts,
            observe,
            policy,
            input,
            result,
        } = completed;
        self.store
            .complete(
                result.work_id,
                &policy.invocation_policy,
                &input,
                &result.events,
                SignedResult {
                    result: result.result,
                    signature: result.result_signature,
                },
                self.now(),
            )
            .await?;
        if let Some(observe) = observe {
            observe(&policy.invocation_policy, facts, &result.output);
        }
        Ok(result)
    }

    /// Propose, have accepted and open delivery. The returned instant bounds
    /// the delivery by the signed terminal deadline plus bounded grace for
    /// the provider to report the terminal state.
    async fn admit(
        &mut self,
        selection: GrantSelection<'_>,
        input: &PreparedInvocation,
        content: &(LocalStore, Scope),
        hints: &hellas_store::content::SourceHints,
        proposed: Option<&std::sync::atomic::AtomicBool>,
        mut tracker: Option<&mut (dyn ProposalJournal + '_)>,
    ) -> Result<(GrantPolicy, Digest, Link, SystemTime)> {
        if self.store.book().pending_proposal().is_some() {
            return Err(GrantClientError::RecoveryRequired);
        }
        if input.request.assurance > self.assurance() {
            return Err(GrantProtocolError::Assurance.into());
        }
        let channel = self.store.channel().id;
        let prepared = PreparedUpload::new(input, content, hints.clone()).await?;
        let prepared_input_digest = hellas_channel::job::bound_prepared_input_digest(
            self.target.network,
            channel.0,
            input,
        )?;
        let request_commitment = input.request.commitment()?;
        let grace = self.options.control_timeout;
        // When even a fresh session cannot cover the grant, let requests
        // arriving within one control timeout share the dial. The signed
        // deadline below is still bounded by the actual session expiry.
        let lifetime = Duration::from_millis(hellas_auth::authority::MAX_SESSION_LIFETIME_MS);
        let need = Duration::from_millis(self.offer.offer().grant.max_job_millis.get()) + grace;
        let need = if need >= lifetime {
            lifetime.saturating_sub(grace).max(grace)
        } else {
            need
        };
        // Connection and standing are one setup with one deadline.
        let deadline = self.options.context.current() + grace;
        let link = self
            .transport
            .connect(&self.options.context, deadline, need)
            .await?;
        // Preparation and connection setup must not spend an old standing's
        // admission window. Its clock includes every wait after response arrival.
        self.refresh_on(&link, deadline).await?;
        let policy = self
            .offer
            .offer()
            .grant
            .policies
            .iter()
            .find(|p| match selection {
                GrantSelection::Name(name) => p.name == name,
                GrantSelection::Resource(resource) => p.resource == resource,
            })
            .ok_or(GrantError::OutOfScope)?
            .clone();
        policy
            .invocation_policy
            .admit(input, &self.options.signer.public_key())?;
        let now = self.now();
        // The provider clock has advanced at least as far as this standing, so
        // measuring the signed limit from it never exceeds the allowance.
        let terminal = self
            .standing_now
            .0
            .checked_add(self.offer.offer().grant.max_job_millis.get())
            .ok_or(GrantError::Malformed)?;
        // Work must end, and report its terminal state, before the session
        // that delivers it expires; the host would cancel it at that instant.
        let local = self.options.context.current();
        let terminal = link.expires().map_or(terminal, |expires| {
            let carried = expires
                .duration_since(local)
                .unwrap_or(Duration::ZERO)
                .saturating_sub(grace)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            terminal.min(now.0.saturating_add(carried))
        });
        let span = terminal.saturating_sub(now.0);
        // Integer milliseconds need one tick for admission and one for execution.
        if span < 2 {
            return Err(GrantClientError::AdmissionExpired);
        }
        let finish_by = local + Duration::from_millis(span) + self.options.control_timeout;
        let mut a = GrantJobAuthorizationV1 {
            channel_id: channel,
            generation: self.store.channel().generation,
            grant_id: self.target.grant,
            grant_revision: self.offer.offer().grant.revision,
            resource_id: policy.resource,
            resource_revision: policy.revision,
            pricing_revision: policy.pricing.revision,
            work_policy_digest: hellas_channel::job::policy_digest(
                self.target.network,
                channel.0,
                &policy.invocation_policy,
            )?,
            input_content: prepared.reference,
            prepared_input_digest,
            proposal_nonce: self.store.next_nonce()?,
            // Allow admission (including verified asset staging) as long as the
            // control request itself can wait, leaving time for execution.
            acceptance_deadline_ms: UnixMillis(
                now.0 + (span / 2).min(u64::try_from(grace.as_millis()).unwrap_or(u64::MAX)),
            ),
            request_commitment,
            environment_commitment: input.request.execution_environment,
            terminal_deadline_ms: UnixMillis(terminal),
            delivery_deadline_ms: UnixMillis(
                terminal.checked_add(300_000).ok_or(GrantError::Malformed)?,
            ),
        };
        let sent = self
            .send_proposal(
                &a,
                (input, &prepared, content, hints),
                &link,
                now,
                proposed,
                tracker.as_deref_mut(),
                None,
            )
            .await;
        // A lost home restarts its nonces below the provider's mark. Its
        // authenticated refusal names the mark; resend once above it.
        let sent = match sent {
            Err(GrantClientError::Refused {
                code: GrantRefusalCode::StaleNonce,
                proposal_nonce_high_water: first,
                ..
            }) => {
                let refused = grant_work_id(self.target.network, &a);
                if first < a.proposal_nonce {
                    return Err(GrantProtocolError::StaleNonce.into());
                }
                if first.checked_add(1).is_none() {
                    return Err(GrantProtocolError::NonceHeadroom.into());
                }
                self.store.advance_nonce(first, self.now()).await?;
                // Preserve the recorded refusal if the retry window closed during persistence.
                let now = self.now();
                if now > a.acceptance_deadline_ms {
                    return Err(GrantClientError::AdmissionExpired);
                }
                a.proposal_nonce = self.store.next_nonce()?;
                match self
                    .send_proposal(
                        &a,
                        (input, &prepared, content, hints),
                        &link,
                        now,
                        proposed,
                        tracker,
                        Some(refused),
                    )
                    .await
                {
                    Err(GrantClientError::Refused {
                        code: GrantRefusalCode::StaleNonce,
                        proposal_nonce_high_water: second,
                        ..
                    }) => Err(GrantClientError::StaleNonce { first, second }),
                    sent => sent,
                }
            }
            sent => sent,
        };
        // Only this first admission can authorize a replacement. Recovery
        // may concern accepted work whose ACK was lost; delivery certainly does.
        let id = match sent {
            Err(GrantClientError::Refused {
                code: GrantRefusalCode::Expired,
                ..
            }) if self.store.book().pending_proposal().is_none() => {
                return Err(GrantClientError::AdmissionExpired);
            }
            sent => sent?,
        };
        Ok((policy, id, link, finish_by))
    }
    /// Durably sign one proposal, send it with its input and apply the
    /// answer. `replaces` names the stale-nonce refusal it resends.
    #[expect(
        clippy::too_many_arguments,
        reason = "one proposal of an admission that owns its link and tracker"
    )]
    async fn send_proposal(
        &mut self,
        a: &GrantJobAuthorizationV1,
        (input, prepared, content, hints): (
            &PreparedInvocation,
            &PreparedUpload,
            &(LocalStore, Scope),
            &hellas_store::content::SourceHints,
        ),
        link: &Link,
        now: UnixMillis,
        proposed: Option<&std::sync::atomic::AtomicBool>,
        mut tracker: Option<&mut (dyn ProposalJournal + '_)>,
        replaces: Option<Digest>,
    ) -> Result<Digest> {
        let id = grant_work_id(self.target.network, a);
        if let Some(tracker) = tracker.as_deref_mut() {
            match replaces {
                None => tracker.bind_proposal(a, id),
                Some(refused) => tracker.rebind_proposal(refused, a, id),
            }
            .map_err(|error| GrantClientError::Attempt(error.to_string()))?;
        }
        let signature = self
            .store
            .propose(&self.offer, *a, input, &self.options.signer, now, proposed)
            .await?;
        self.pending_body.insert(
            id,
            PendingUpload {
                body: input.clone(),
                content: content.clone(),
                hints: hints.clone(),
            },
        );
        let request = AcceptWorkRequest {
            route: Some(WorkRoute::grant(a.channel_id.0)),
            authorization: a.encode(),
            client_signature: signature.bytes().to_vec(),
            prepared_input: encode_reference(prepared.reference),
        };
        // The answer, acceptance or a conclusive refusal, gets the whole
        // control timeout from sending, even if setup was slow.
        let response = control_call(
            &self.options.context,
            "Work/AcceptWork proposal",
            self.options.context.current() + self.options.control_timeout,
            link.accept(request, id, Some((prepared, content)), &self.options.signer),
        )
        .await??;
        self.apply_acceptance(id, response, false, tracker).await?;
        Ok(id)
    }
    pub async fn shutdown(&mut self) -> Result<()> {
        let drained = if let SessionTransport::Local { service, .. } = &self.transport {
            service.drain().await.map_err(GrantClientError::from)
        } else {
            Ok(())
        };
        self.transport = SessionTransport::Closed;
        self.store.close().await;
        drained
    }
}
/// Accepted work owns its stream and verification state while the session
/// admits another proposal. Completion only borrows the journal to commit it.
pub struct GrantDelivery {
    policy: GrantPolicy,
    id: Digest,
    link: Link,
    /// The delivery's one deadline: the signed terminal deadline plus grace
    /// for the provider to report it.
    finish_by: SystemTime,
    acceptance_signature: Signature,
    input: PreparedInvocation,
    channel: ChannelId,
    target: GrantTarget,
    facts: hellas_rpc::protocol::invocation::AdmissionFacts,
    context: Arc<commonware_runtime::tokio::Context>,
    /// Bounds the cancellation exchange, like every control call.
    control_timeout: Duration,
}
pub struct GrantCollected {
    facts: hellas_rpc::protocol::invocation::AdmissionFacts,
    observe: Option<crate::work::VerifiedExecution>,
    policy: GrantPolicy,
    input: PreparedInvocation,
    result: GrantWorkResult,
}
/// Resolves when the caller stops wanting a result.
pub type Stop = futures::future::Shared<futures::future::BoxFuture<'static, ()>>;

/// A verified delivery wins. On disconnect the seller can close the stream
/// before its cancellation reply arrives, so wait for that bounded reply.
async fn collect_or_cancel<T>(
    delivery: impl Future<Output = Result<T>>,
    stop: Option<&Stop>,
    cancel: impl Future<Output = bool>,
) -> Result<T> {
    let Some(stop) = stop else {
        return delivery.await;
    };
    tokio::pin!(delivery, cancel);
    tokio::select! {
        biased;
        () = stop.clone() => {}
        result = &mut delivery => return result,
    }
    tokio::select! {
        biased;
        result = &mut delivery => {
            if result.is_err() && cancel.await { return Err(GrantClientError::Cancelled); }
            result
        }
        confirmed = &mut cancel => {
            if confirmed { return Err(GrantClientError::Cancelled); }
            delivery.await
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn disconnect_preserves_verified_delivery_and_waits_for_confirmation_on_error() {
    use futures::FutureExt;
    use std::future::{pending, ready};
    let stop = ready(()).boxed().shared();
    let error = || ready(Err::<(), _>(GrantClientError::Closed));
    let result = collect_or_cancel(error(), Some(&stop), ready(true)).await;
    assert!(matches!(result, Err(GrantClientError::Cancelled)));
    let result = collect_or_cancel(error(), Some(&stop), ready(false)).await;
    assert!(matches!(result, Err(GrantClientError::Closed)));
    collect_or_cancel(ready(Ok(())), Some(&stop), pending())
        .await
        .unwrap();
}

impl GrantDelivery {
    pub async fn collect(
        self,
        progress: Option<PaidProgress>,
        accepted: Option<crate::work::Accepted>,
        observe: Option<crate::work::VerifiedExecution>,
    ) -> Result<GrantCollected> {
        self.collect_with_cancel(progress, accepted, observe, None)
            .await
    }

    /// Collect the terminal result until the job deadline. If the caller
    /// requests cancellation, keep collecting until the provider confirms
    /// cancellation or delivery finishes, whichever comes first.
    pub async fn collect_with_cancel(
        self,
        progress: Option<PaidProgress>,
        accepted: Option<crate::work::Accepted>,
        observe: Option<crate::work::VerifiedExecution>,
        cancel: Option<&Stop>,
    ) -> Result<GrantCollected> {
        let Self {
            policy,
            id,
            link,
            finish_by,
            acceptance_signature,
            input,
            channel,
            target,
            facts,
            context,
            control_timeout,
        } = self;
        let delivery = StreamResultRequest {
            route: Some(WorkRoute::grant(channel.0)),
            work_id: id.as_bytes().to_vec(),
            client_signature: Vec::new(),
        };
        let producer = PublicKey::Secp256k1(grant_producer(&target.provider)?.to_bytes());
        if let Some(accepted) = &accepted {
            accepted(hellas_rpc::provenance::ExecutionProvenance {
                commitment_id: *id.as_bytes(),
                provider: producer,
            });
        }
        let delivered = async {
            let mut stream = link.stream(delivery).await?;
            let mut verifier = StreamVerifier::new(
                input.request.clone(),
                producer,
                facts.max_transcript_payload_bytes as usize,
            )?;
            let mut seen = 0u64;
            let mut captured_bytes = 9u64;
            let mut captured_heap = 0u64;
            // Compute may remain silent throughout compilation and execution.
            while let Some(event) = stream.next().await {
                let event = event?;
                use prost::Message;
                if event.encoded_len() as u64 > u64::from(facts.max_encoded_result_frame) {
                    return Err(GrantProtocolError::FrameBound.into());
                }
                match event.outcome {
                    Some(work_stream_event::Outcome::Prefix(bytes)) => {
                        for event in decode_transcript(
                            &bytes,
                            hellas_channel::work_store::journal::MAX_RECORD_BYTES,
                        )
                        .map_err(GrantClientError::from)?
                        {
                            seen += 1;
                            captured_bytes = captured_bytes.saturating_add(
                                hellas_rpc::canonical_dag_cbor(&event)?.len() as u64,
                            );
                            captured_heap = captured_heap.saturating_add(
                                event
                                    .retained_heap_bytes()
                                    .and_then(|n| {
                                        n.checked_add(
                                            4 * std::mem::size_of::<OutputEventEnvelope>(),
                                        )
                                    })
                                    .map(|n| n as u64)
                                    .unwrap_or(u64::MAX),
                            );
                            if seen >= facts.max_output_events
                                || captured_bytes > facts.max_spool_bytes
                                || captured_heap > facts.max_spool_bytes
                            {
                                return Err(GrantProtocolError::OutputBound.into());
                            }
                            verifier.push(event.clone())?;
                            if verifier.terminal_seen() {
                                return Err(GrantProtocolError::PrefixKind.into());
                            }
                            if let Some(progress) = &progress {
                                progress(event).map_err(GrantClientError::from)?;
                            }
                        }
                    }
                    Some(work_stream_event::Outcome::Terminal(terminal)) => {
                        let tail = decode_transcript(
                            &terminal.terminal_transcript,
                            hellas_channel::work_store::journal::MAX_RECORD_BYTES,
                        )
                        .map_err(GrantClientError::from)?;
                        if tail.len() != 1 {
                            return Err(GrantProtocolError::TerminalCount.into());
                        }
                        for event in tail {
                            verifier.push(event)?;
                        }
                        let signed = SignedResult {
                            result: WorkResult::decode(&terminal.result)
                                .map_err(GrantClientError::from)?,
                            signature: Signature::Secp256k1(
                                terminal
                                    .provider_signature
                                    .as_slice()
                                    .try_into()
                                    .map_err(GrantClientError::from)?,
                            ),
                        };
                        if stream.next().await.transpose()?.is_some() {
                            return Err(GrantProtocolError::AfterTerminal.into());
                        }
                        let (_, events) = verifier.finish()?;
                        let output = input
                            .verify_admitted_output(
                                &policy.invocation_policy,
                                facts,
                                &producer,
                                &events,
                            )?
                            .output;
                        return Ok((signed, events, output));
                    }
                    Some(work_stream_event::Outcome::Refused(refusal)) => {
                        return Err(refusal_error(&refusal, Some((&target, channel, id)))?);
                    }
                    _ => return Err(GrantProtocolError::StreamEvent.into()),
                }
            }
            Err(GrantProtocolError::MissingResult.into())
        };
        // A pending cancellation must not stall delivery or extend its deadline.
        let cancellation = async {
            let request = CancelWorkRequest {
                route: Some(WorkRoute::grant(channel.0)),
                work_id: id.as_bytes().to_vec(),
            };
            let cancelled = control_call(
                &context,
                "Work/CancelWork",
                context.current() + control_timeout,
                link.cancel(request),
            )
            .await
            .and_then(|response| response)
            .and_then(|response| match response.outcome {
                Some(
                    cancel_work_response::Outcome::Cancelled(_)
                    | cancel_work_response::Outcome::Ended(_),
                ) => Ok(()),
                Some(cancel_work_response::Outcome::Refused(refusal)) => {
                    Err(refusal_error(&refusal, None)?)
                }
                None => Err(GrantProtocolError::CancelOutcome.into()),
            });
            if let Err(error) = &cancelled {
                tracing::warn!(work = %id, %error, "provider did not confirm cancellation");
            }
            cancelled.is_ok()
        };
        let (signed, events, output) = tokio::select! {
            biased;
            result = collect_or_cancel(delivered, cancel, cancellation) => result?,
            () = context.sleep_until(finish_by) => return Err(GrantClientError::Timeout {
                operation: "Work/StreamResult",
            }),
        };
        Ok(GrantCollected {
            facts,
            observe,
            policy,
            input,
            result: GrantWorkResult {
                work_id: id,
                acceptance_signature,
                result: signed.result,
                events,
                output,
                provider_key: producer,
                result_signature: signed.signature,
            },
        })
    }
}

#[doc(hidden)]
pub fn refusal_error(
    refusal: &WorkRefused,
    delivery: Option<(&GrantTarget, ChannelId, Digest)>,
) -> Result<GrantClientError> {
    let detail = refusal
        .grant
        .as_ref()
        .ok_or(GrantProtocolError::RefusalDetails)?;
    let code = GrantRefusalCode::try_from(detail.code).map_err(GrantClientError::from)?;
    if code == GrantRefusalCode::Unspecified {
        return Err(GrantProtocolError::UnspecifiedRefusal.into());
    }
    let stale = code == GrantRefusalCode::StaleNonce;
    if stale != (detail.proposal_nonce_high_water != 0)
        || (stale && refusal.code != WorkRefusalCode::Invalid as i32)
    {
        return Err(GrantProtocolError::StaleNonce.into());
    }
    if let Some(terminal) = &detail.terminal {
        let (target, channel, id) =
            delivery.ok_or(GrantProtocolError::UnexpectedTerminalMetadata)?;
        let state = GrantTerminalState::try_from(terminal.state).map_err(GrantClientError::from)?;
        let coherent = match state {
            GrantTerminalState::Finished => {
                code == GrantRefusalCode::OutputUnavailable && !terminal.result.is_empty()
            }
            GrantTerminalState::Failed => code == GrantRefusalCode::Indeterminate,
            GrantTerminalState::Released => {
                code == GrantRefusalCode::Released && terminal.result.is_empty()
            }
            GrantTerminalState::Indeterminate => {
                code == GrantRefusalCode::Indeterminate && terminal.result.is_empty()
            }
            GrantTerminalState::Unspecified => false,
        };
        if !coherent
            || terminal.work_id != id.as_bytes()
            || terminal.result.is_empty() != terminal.provider_signature.is_empty()
        {
            return Err(GrantProtocolError::TerminalMetadata.into());
        }
        if !terminal.result.is_empty() {
            let result = WorkResult::decode(&terminal.result).map_err(GrantClientError::from)?;
            if result.work_id != id {
                return Err(GrantProtocolError::TerminalIdentity.into());
            }
            let signature = Signature::Secp256k1(
                terminal
                    .provider_signature
                    .as_slice()
                    .try_into()
                    .map_err(GrantClientError::from)?,
            );
            hellas_auth::signature::verify_digest_signature(
                &PublicKey::Secp256k1(grant_producer(&target.provider)?.to_bytes()),
                &signature,
                result.digest(target.network, channel.0),
            )
            .map_err(GrantClientError::from)?;
        }
    }
    Ok(GrantClientError::Refused {
        code,
        current_revision: detail.current_revision,
        proposal_nonce_high_water: detail.proposal_nonce_high_water,
        terminal: detail.terminal.clone(),
        limit: detail
            .limit
            .as_ref()
            .map(|limit| {
                hellas_authority::work_store::grant::refusal::limit_from_wire(limit)
                    .ok_or(GrantProtocolError::RefusalDetails)
            })
            .transpose()?,
    })
}

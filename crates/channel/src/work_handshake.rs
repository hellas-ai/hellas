//! Exchange the revisions for one bilateral channel open. The offer commits both funding
//! lists and all terms. Side A journals its consent first and Side B journals the completed
//! transaction before replying. Replays return the durable revision.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use crate::endpoint_lock::{EndpointGuard, EndpointLock};

use hellas_kernel::{ChannelTerms, EdgeId, PartyAuth, Secp256k1Signer, Secp256k1Verifier, Side};
use hellas_wire::{StreamTransport, TransportContext, WireStatus};

use crate::model::bundle::{ChannelSetup, SetupBundleError};
use crate::model::setup::{ProviderChannelPolicy, WorkChannelDescriptor};
use crate::work::{Refusal, WorkRefusal};
use crate::work_close::TxSink;
use crate::work_open::{
    FinalizedSetup, SetupAdvance, SetupChannel, SetupDriveError, SetupQuery, advance_setup,
    setup_query,
};
use crate::work_store::{SetupRecord, SetupState, SetupStateError, SetupStore, WorkStoreError};
use hellas_rpc::pb::work::{
    ExchangeSetupRequest, ExchangeSetupResponse, SetupAdvanced, WorkRefused,
    exchange_setup_response::Outcome,
};
use hellas_rpc::services::work_setup::{WorkSetupClientImpl, WorkSetupHandler};

// ── Refusals ──────────────────────────────────────────────────────────

/// Maps one journal answer onto the wire's six refusals.
///
/// The split that matters is whose fault it is. Everything a
/// [`SetupStateError`] grades is a judgement about the bytes the caller
/// sent — a signature that is not the named party's, a revision that
/// does not extend the retained one, a bundle over another channel — and
/// all of it is permanent for those bytes, which is what `Invalid`
/// means. The two exceptions are about state rather than bytes: a
/// handshake that has already ended will not take another revision
/// however well formed it is, and a file that will not append is this
/// endpoint's own storage.
fn refuse(error: &WorkStoreError) -> Refusal {
    let code = match error {
        WorkStoreError::Storage(_) | WorkStoreError::Content(_) => WorkRefusal::Unavailable,
        WorkStoreError::Setup(SetupStateError::Ended(_)) => WorkRefusal::Declined,
        WorkStoreError::Setup(_) => WorkRefusal::Invalid,
        // A channel record cannot reach a setup journal: `SetupStore`
        // takes `SetupRecord` and nothing else. Mapped so the match is
        // total, and no test claims to reach it.
        WorkStoreError::Channel(_) => WorkRefusal::Invalid,
    };
    Refusal::new(code, error.to_string())
}

/// Why one endpoint could not take a step of the handshake.
#[derive(Debug, thiserror::Error)]
pub enum SetupExchangeError {
    /// The peer refused.
    #[error("the peer refused as {refusal}: {reason}")]
    Refused {
        /// Which of the six answers came back.
        refusal: WorkRefusal,
        /// The peer's diagnostic text, unchecked and uncovered by any
        /// digest.
        reason: String,
    },
    /// The response was not one of the shapes the service defines.
    #[error("the peer's response has no readable {0}")]
    Malformed(&'static str),
    /// This endpoint holds no revision to offer or to extend.
    #[error("this endpoint has journaled no revision of this handshake")]
    NothingHeld,
    /// The journal refused the revision, or could not take it.
    #[error(transparent)]
    Store(#[from] WorkStoreError),
    /// The call did not complete.
    #[error("the setup call failed: {0}")]
    Transport(#[from] WireStatus),
}

// ── One endpoint's half of the handshake ──────────────────────────────

/// Whether this endpoint countersigns payment terms, and over what.
///
/// Not a role argument. Which signatures an endpoint *may* make is the
/// bundle's question and the terms answer it; this answers a different
/// one, which no signature can: whether the channel a client has
/// proposed is a channel this operator will work over. A client has no
/// answer to give, and [`Self::Proposes`] is that rather than a policy
/// nobody filled in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentAdmission {
    /// This endpoint proposes payment terms and never countersigns
    /// them. The policy is the client's copy of the channel configuration;
    /// it is opened before revision 2 is signed so the close state for the
    /// authorization it exports is durable even if the provider declines it.
    Proposes(Box<ProviderChannelPolicy>),
    /// This endpoint countersigns a payment only over terms its own
    /// configuration admits.
    Admits(Box<ProviderChannelPolicy>),
}

/// One endpoint's setup journal and the key it signs revisions with.
///
/// Either endpoint: there is no role field, and the three steps below
/// are refused to the wrong party by the bundle's own signature checks
/// rather than by anything here.
#[derive(Debug)]
pub struct SetupEndpoint {
    store: SetupStore,
    signer: Secp256k1Signer,
    admission: PaymentAdmission,
}

impl SetupEndpoint {
    fn authorize(
        &self,
        bundle: &ChannelSetup,
        side: Side,
    ) -> Result<PartyAuth, SetupExchangeError> {
        let authority = bundle
            .parties()
            .get(side)
            .authority_of(self.signer.party_key())
            .ok_or_else(|| {
                WorkStoreError::Setup(SetupStateError::Bundle(SetupBundleError::BadAuthorization(
                    side,
                )))
            })?;
        Ok(PartyAuth::new(
            authority,
            self.signer.sign(bundle.consent(side, authority)).into(),
        ))
    }

    /// Takes one setup journal, the settlement key its revisions are
    /// signed with, and what this endpoint will countersign a payment
    /// over.
    #[must_use]
    pub const fn new(
        store: SetupStore,
        signer: Secp256k1Signer,
        admission: PaymentAdmission,
    ) -> Self {
        Self {
            store,
            signer,
            admission,
        }
    }

    /// Returns what this endpoint's handshake has durably reached.
    #[must_use]
    pub const fn state(&self) -> &SetupState {
        self.store.state()
    }

    pub async fn propose_payment(&mut self) -> Result<&SetupState, SetupExchangeError> {
        let bundle = self
            .state()
            .bundle()
            .ok_or(SetupExchangeError::NothingHeld)?
            .clone();
        let descriptor = self.proposal_descriptor(bundle.edge(), *bundle.terms())?;
        let auth = self.authorize(&bundle, Side::A)?;
        let signed = bundle
            .sign(Side::A, auth)
            .map_err(|err| WorkStoreError::Setup(SetupStateError::Bundle(err)))?;
        self.commit_armed(&signed, descriptor).await
    }

    /// Takes one revision a peer answered with.
    ///
    /// Every rule is the journal's: the signatures are verified against
    /// the parties the terms name, the revision must extend the one
    /// held without rewriting it, and the bundle must be over this
    /// journal's own network and channel.
    ///
    /// # Errors
    ///
    /// [`SetupExchangeError::Store`] for every one of those rules, and
    /// when the record cannot be made durable.
    pub async fn import(&mut self, bundle: &[u8]) -> Result<&SetupState, SetupExchangeError> {
        Ok(self
            .store
            .commit(
                SetupRecord::Bundle {
                    bundle: bundle.to_vec(),
                },
                &Secp256k1Verifier::new(),
            )
            .await?)
    }

    pub async fn import_offer(
        &mut self,
        peer: [u8; 32],
        offer: crate::model::offer::SignedPaidOffer,
    ) -> Result<&SetupState, SetupExchangeError> {
        Ok(self
            .store
            .commit(
                SetupRecord::Offer {
                    peer,
                    offer: Box::new(offer),
                },
                &Secp256k1Verifier::new(),
            )
            .await?)
    }

    /// Answers one offered revision with the revision that extends it.
    ///
    /// The server half, and the order is the whole of it: the offered
    /// revision is journaled, this endpoint's own countersignature is
    /// journaled inside the revision that carries it, and only then are
    /// bytes returned. Nothing is signed and held in memory.
    ///
    /// An empty offer is a caller that holds nothing and wants this
    /// endpoint's proposal. A replayed offer writes nothing and is
    /// answered with the same bytes.
    async fn advance(&mut self, offered: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.store
            .check_authority()
            .map_err(|error| refuse(&error))?;
        if self
            .state()
            .end()
            .is_some_and(|end| end != crate::work_store::SetupEnd::Complete)
        {
            return Err(Refusal::new(WorkRefusal::Expired, "setup has ended"));
        }
        if !offered.is_empty() {
            self.store
                .commit(
                    SetupRecord::Bundle {
                        bundle: offered.to_vec(),
                    },
                    &Secp256k1Verifier::new(),
                )
                .await
                .map_err(|error| refuse(&error))?;
        }

        if let Some(bundle) = self.state().bundle().filter(|b| b.revision() == 2).cloned() {
            let descriptor = self.admit(bundle.edge(), *bundle.terms())?;
            let auth = self
                .authorize(&bundle, Side::B)
                .map_err(|e| Refusal::new(WorkRefusal::Invalid, e.to_string()))?;
            let next = bundle
                .sign(Side::B, auth)
                .map_err(|e| Refusal::new(WorkRefusal::Invalid, e.to_string()))?;
            self.commit_armed(&next, descriptor)
                .await
                .map_err(|error| match error {
                    SetupExchangeError::Store(store) => refuse(&store),
                    other => Refusal::new(WorkRefusal::Unavailable, other.to_string()),
                })?;
        }

        self.state()
            .bundle_bytes()
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                Refusal::new(
                    WorkRefusal::NotReady,
                    "this endpoint has journaled no revision of this handshake",
                )
            })
    }

    /// Decides whether this endpoint will work over the channel a
    /// client has proposed.
    ///
    /// The descriptor `admit` returns is load-bearing recovery state. The
    /// caller commits it in the revision-3 `ArmedBundle` before returning
    /// the countersignature; funded recovery later reprices settlement from
    /// coherent edge state without repeating this new-work admission.
    fn admit(&self, edge: EdgeId, terms: ChannelTerms) -> Result<WorkChannelDescriptor, Refusal> {
        match &self.admission {
            PaymentAdmission::Proposes(_) => Err(Refusal::new(
                WorkRefusal::Declined,
                "this endpoint proposes payment terms and does not countersign them",
            )),
            PaymentAdmission::Admits(policy) => match policy.admit(edge, terms) {
                Ok(descriptor) => Ok(descriptor),
                Err(error) => Err(Refusal::new(WorkRefusal::Declined, error.to_string())),
            },
        }
    }

    fn proposal_descriptor(
        &self,
        edge: EdgeId,
        terms: ChannelTerms,
    ) -> Result<WorkChannelDescriptor, SetupExchangeError> {
        let PaymentAdmission::Proposes(policy) = &self.admission else {
            return Err(SetupExchangeError::Store(WorkStoreError::Setup(
                SetupStateError::WrongRole {
                    step: "proposing payment terms",
                },
            )));
        };
        policy.admit(edge, terms).map_err(|error| {
            SetupExchangeError::Store(WorkStoreError::Setup(SetupStateError::Descriptor(error)))
        })
    }

    /// Journals an executable revision and its close-only recovery data in
    /// one committed record.
    async fn commit_armed(
        &mut self,
        bundle: &ChannelSetup,
        close_descriptor: WorkChannelDescriptor,
    ) -> Result<&SetupState, SetupExchangeError> {
        Ok(self
            .store
            .commit(
                SetupRecord::ArmedBundle {
                    bundle: bundle.encode(),
                    close_descriptor: Box::new(close_descriptor),
                },
                &Secp256k1Verifier::new(),
            )
            .await?)
    }
}

// ── The service ───────────────────────────────────────────────────────

/// The generated `WorkSetup` handler over one endpoint's setup journal.
///
/// Cheap to clone and shared by every connection, because one setup has
/// one journal however many peers dial it. The lock serialises the
/// concurrent calls of one process; the journal's own exclusive lock is
/// what excludes a second process. Acquiring the lock yields to other tasks.
/// Its guard may span journal I/O, but never chain or network waits.
///
/// That exclusive lock is also why driving the setup is a method here
/// rather than something a runner arranges for itself: a second
/// [`SetupStore::open`] on this root is refused, so while this service
/// exists there is exactly one journal and this is what reaches it.
#[derive(Clone, Debug)]
pub struct SetupService {
    endpoint: Arc<EndpointLock<SetupEndpoint>>,
    driving: Arc<std::sync::atomic::AtomicBool>,
}

struct SetupGuard<'a>(EndpointGuard<'a, SetupEndpoint>);

impl Deref for SetupGuard<'_> {
    type Target = SetupStore;

    fn deref(&self) -> &Self::Target {
        &self.0.store
    }
}

impl DerefMut for SetupGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0.store
    }
}

/// The authority to take this setup's next step, and the only thing that
/// has it.
///
/// Positive rather than absent, exactly as `WorkService`'s channel
/// driver is: a step submits an Open, records a marker, or mounts a
/// channel, and two of them running at once would do those things twice.
/// A `&mut SetupStore` would say the same thing by owning the store; this
/// says it while the store stays behind the lock that keeps the ALPN
/// answering.
///
/// The slot is returned by [`Drop`], which covers success, error, unwind
/// and a dropped future.
#[derive(Debug)]
pub struct SetupDriver<'a> {
    service: &'a SetupService,
}

impl Drop for SetupDriver<'_> {
    fn drop(&mut self) {
        self.service
            .driving
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

impl SetupChannel for SetupDriver<'_> {
    async fn store(
        &mut self,
    ) -> Result<impl DerefMut<Target = SetupStore> + Send, SetupDriveError> {
        self.service.store().await
    }
}

impl SetupDriver<'_> {
    /// Takes one step without holding the journal across a sink wait.
    ///
    /// The step is [`advance_setup`]'s and no other: what is different
    /// here is only where the borrow begins and ends, so a setup can be
    /// driven while the `WorkSetup` ALPN keeps being answered from the
    /// same journal. What it returns is unchanged, including
    /// [`SetupAdvance::mounted`] — a caller still mounts by receiving.
    ///
    /// # Errors
    ///
    /// [`SetupDriveError::Busy`] when the journal cannot be reached, and
    /// whatever [`advance_setup`] raises otherwise.
    pub async fn advance<T>(
        &mut self,
        read: &FinalizedSetup,
        sink: &T,
        now: std::time::SystemTime,
    ) -> Result<SetupAdvance, SetupDriveError>
    where
        T: TxSink + ?Sized,
    {
        advance_setup(read, sink, self, &Secp256k1Verifier::new(), now).await
    }
}

impl SetupService {
    /// Take the outgoing revision before waiting for the provider.
    pub async fn outgoing(&self) -> Result<ExchangeSetupRequest, SetupDriveError> {
        let endpoint = self.store().await?;
        endpoint.0.store.check_authority()?;
        Ok(prepare_setup_exchange(&endpoint.0))
    }

    /// Import the peer's response through the same writer as chain observation.
    pub async fn accept_exchange(
        &self,
        response: ExchangeSetupResponse,
    ) -> Result<(), SetupExchangeError> {
        let mut endpoint = self.endpoint.lock().await.map_err(|_| {
            SetupExchangeError::Store(crate::work_store::StorageError::Poisoned.into())
        })?;
        apply_setup_exchange(&mut endpoint, response).await
    }

    /// Stop using this setup before handing its journal to another owner.
    pub async fn close(&self) {
        self.endpoint.lock_for_shutdown().await.store.close().await;
    }

    /// Read retained setup facts through the same writer used by dispatch and driving.
    pub async fn state(&self) -> Result<SetupState, SetupDriveError> {
        Ok(self.store().await?.state().clone())
    }

    /// What a read for this setup's next step must ask, once it names a
    /// edge.
    pub async fn query(&self) -> Result<Option<SetupQuery>, SetupDriveError> {
        Ok(setup_query(self.store().await?.state()))
    }
    /// Wraps one setup endpoint as a dispatchable service.
    #[must_use]
    pub fn new(endpoint: SetupEndpoint) -> Self {
        Self {
            endpoint: Arc::new(EndpointLock::new(endpoint)),
            driving: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Takes this setup's one driving authority, or says it is already
    /// taken.
    ///
    /// # Errors
    ///
    /// [`SetupDriveError::Busy`] while a driver is live.
    pub fn drive(&self) -> Result<SetupDriver<'_>, SetupDriveError> {
        self.driving
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| SetupDriveError::Busy)?;
        Ok(SetupDriver { service: self })
    }

    /// Takes one step of this setup under that authority.
    ///
    /// # Errors
    ///
    /// [`SetupDriveError::Busy`] while another driver owns this setup,
    /// and whatever [`SetupDriver::advance`] raises otherwise.
    pub async fn advance_setup<T>(
        &self,
        read: &FinalizedSetup,
        sink: &T,
        now: std::time::SystemTime,
    ) -> Result<SetupAdvance, SetupDriveError>
    where
        T: TxSink + ?Sized,
    {
        self.drive()?.advance(read, sink, now).await
    }

    async fn store(&self) -> Result<SetupGuard<'_>, SetupDriveError> {
        self.endpoint
            .lock()
            .await
            .map(SetupGuard)
            .map_err(|_| SetupDriveError::Busy)
    }

    /// Answers one exchange, or says why not.
    async fn exchange(&self, request: &ExchangeSetupRequest) -> ExchangeSetupResponse {
        let outcome = match self.store().await {
            Ok(mut held) => {
                let endpoint = &mut held.0;
                if request.setup_id != endpoint.state().setup_id().as_bytes() {
                    Err(Refusal::new(
                        WorkRefusal::Invalid,
                        "setup route names another channel",
                    ))
                } else {
                    endpoint.advance(&request.bundle).await
                }
            }
            // A handler panicked mid-commit while holding this. The
            // durable effect of that is not knowable here, so the
            // endpoint is not recovered and every later call says so.
            Err(_) => Err(Refusal::new(
                WorkRefusal::Unavailable,
                "the setup endpoint lock is poisoned",
            )),
        };
        ExchangeSetupResponse {
            outcome: Some(match outcome {
                Ok(bundle) => Outcome::Advanced(SetupAdvanced { bundle }),
                Err(refusal) => Outcome::Refused(WorkRefused {
                    grant: None,
                    code: refusal.code.code() as i32,
                    reason: refusal.reason,
                }),
            }),
        }
    }
}

impl WorkSetupHandler for SetupService {
    async fn request_offer(
        &self,
        _request: hellas_rpc::pb::work::RequestOfferRequest,
        _context: TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::RequestOfferResponse>> + Send,
        WireStatus,
    > {
        Err::<hellas_rpc::pb::work::RequestOfferResponse, _>(WireStatus::new(
            hellas_wire::WireCode::Unavailable,
            "offer allocation requires a provider",
        ))
    }
    async fn exchange_setup(
        &self,
        request: ExchangeSetupRequest,
        _context: TransportContext,
    ) -> Result<impl Into<hellas_rpc::call::WithTrailer<ExchangeSetupResponse>> + Send, WireStatus>
    {
        Ok(self.exchange(&request).await)
    }
}

// ── The client half ───────────────────────────────────────────────────

/// Offers what this endpoint holds and journals what comes back.
///
/// One round trip of the handshake, over a live transport. Called with
/// nothing held it asks for the peer's proposal; called holding a
/// revision the peer has not answered yet it asks for the answer.
/// Called holding the last revision it is a no-op that costs a round
/// trip, because both journals recognise what they already hold.
///
/// What it advanced to is read off the endpoint, because that is where
/// the answer durably is: a revision this function returned and the
/// journal did not hold would be two accounts of the same handshake.
///
/// # Errors
///
/// [`SetupExchangeError::Transport`] when the call does not complete,
/// [`SetupExchangeError::Refused`] for a refusal,
/// [`SetupExchangeError::Malformed`] for a response this service does
/// not define, and whatever [`SetupEndpoint::import`] raises.
/// Builds the request under a brief immutable endpoint borrow.
#[must_use]
pub fn prepare_setup_exchange(endpoint: &SetupEndpoint) -> ExchangeSetupRequest {
    ExchangeSetupRequest {
        setup_id: endpoint.state().setup_id().as_bytes().to_vec(),
        bundle: endpoint
            .state()
            .bundle_bytes()
            .map(<[u8]>::to_vec)
            .unwrap_or_default(),
    }
}

/// Performs only the network phase; it owns no endpoint or store borrow.
pub async fn send_setup_exchange<T>(
    transport: T,
    request: ExchangeSetupRequest,
) -> Result<ExchangeSetupResponse, SetupExchangeError>
where
    T: StreamTransport + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
    T::Stream: 'static,
{
    Ok(WorkSetupClientImpl::new(transport)
        .exchange_setup(request)
        .await?)
}

/// Applies one network answer after the endpoint has been reacquired.
pub async fn apply_setup_exchange(
    endpoint: &mut SetupEndpoint,
    response: ExchangeSetupResponse,
) -> Result<(), SetupExchangeError> {
    let bundle = match response.outcome {
        Some(Outcome::Advanced(advanced)) => advanced.bundle,
        Some(Outcome::Refused(refused)) => {
            return Err(SetupExchangeError::Refused {
                refusal: WorkRefusal::from_code(refused.code)
                    .ok_or(SetupExchangeError::Malformed("refusal code"))?,
                reason: refused.reason,
            });
        }
        None => return Err(SetupExchangeError::Malformed("outcome")),
    };
    endpoint.import(&bundle).await?;
    Ok(())
}

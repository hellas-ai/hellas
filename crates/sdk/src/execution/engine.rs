//! One step of the engine at a time, for tests that interrupt or corrupt it.
pub use super::*;
use crate::client_owner::ClientOwner;
use crate::node::{OperationId, operations};
use crate::paid_client::{PaidQuote, PaidWorkOptions, SessionFundingOptions};
pub use crate::transact::{PurchaseError, TransactError};
use hellas_auth::authority::PrincipalId;
use hellas_chain::chain_dir::ChainDir;
use hellas_client::ProviderAddress;
use hellas_client::grant::{GrantSession, GrantSessionOptions, GrantTransport};
use hellas_private::StoreLocation;
use tokio::sync::Mutex;

#[derive(Clone)]
enum Place {
    Paid(Box<ChainDir>),
    Grant(StoreLocation),
}

/// One operation's record, and the terms a caller opens it on.
#[derive(Clone)]
pub struct Stored {
    place: Place,
    row: Row,
}

impl Stored {
    pub fn paid(
        chain: &ChainDir,
        provider: ProviderAddress,
        owner: PrincipalId,
        job: &Job,
        id: [u8; 16],
    ) -> Self {
        let id = OperationId::from_bytes(id);
        Self {
            place: Place::Paid(Box::new(chain.clone())),
            row: Row::purchase(chain.network(), owner, provider, id, job),
        }
    }

    pub fn grant(
        options: &GrantSessionOptions,
        resource: ResourceId,
        job: &Job,
        id: [u8; 16],
    ) -> Result<Self> {
        Ok(Self {
            place: Place::Grant(options.journal_root.clone()),
            row: Row::grant(options, resource, OperationId::from_bytes(id), job)?,
        })
    }

    /// Keep only the metadata of a result, never its bytes.
    pub fn without_result(mut self) -> Self {
        self.row.retain = 0;
        self
    }

    /// The grant attempt at `job` that `file` selects.
    pub async fn selected(
        options: &GrantSessionOptions,
        resource: ResourceId,
        job: &Job,
        file: &std::path::Path,
    ) -> Result<Self> {
        let new = Self::grant(options, resource, job, rand::random())?;
        let channels = &options.journal_root;
        let id = operations::select_grant(channels, new.row, job, Some(file)).await?;
        Self::grant(options, resource, job, id.to_bytes())
    }

    /// Another attempt on the same terms.
    pub fn with_id(&self, id: [u8; 16]) -> Self {
        let mut other = self.clone();
        other.row.id = id.into();
        other.row.seed = Some(rand::random::<[u8; 32]>().into());
        other
    }

    /// The same record opened by a caller that kept only its job's digests.
    pub fn expecting(mut self, job: Digest, input: Digest, price: u64) -> Self {
        self.row.job = Some(job.as_bytes().into());
        self.row.input = input.as_bytes().into();
        self.row.price = Some(price.to_be_bytes().into());
        self
    }

    pub async fn open(&self) -> Result<ExecutionAttempt> {
        self.own(true).await
    }

    pub async fn reopen(&self) -> Result<ExecutionAttempt> {
        self.own(false).await
    }

    async fn own(&self, create: bool) -> Result<ExecutionAttempt> {
        match &self.place {
            Place::Paid(chain) => ExecutionAttempt::purchase(chain, &self.row, create).await,
            Place::Grant(root) => ExecutionAttempt::grant(root, &self.row, create).await,
        }
    }

    async fn catalog(&self, create: bool) -> Option<Catalog> {
        match &self.place {
            Place::Paid(chain) => Catalog::paid(chain, create).await,
            Place::Grant(channels) => Catalog::grants(channels, create).await,
        }
        .unwrap()
    }

    pub async fn record(&self) -> Option<Row> {
        let catalog = self.catalog(false).await?;
        let id = self.row.id().unwrap();
        let row = catalog.row(&self.row.owner, &self.row.network, id);
        row.await.unwrap()
    }

    /// Simulate an interruption with these operation facts and no completion.
    pub async fn seed(&self, record: &Row) -> Row {
        let mut row = record.clone();
        row.id.clone_from(&self.row.id);
        row.input.clone_from(&self.row.input);
        let held = self.record().await;
        row.retain = held.as_ref().unwrap_or(&self.row).retain;
        row.selector = held.and_then(|r| r.selector);
        self.catalog(true)
            .await
            .unwrap()
            .replace_for_test(&row)
            .await;
        row
    }

    pub async fn damage_result(&self) {
        let catalog = self.catalog(false).await.unwrap();
        catalog.damage_result_for_test(&self.row).await;
    }
}

/// The production opener, on parts the caller holds.
#[expect(clippy::too_many_arguments, reason = "the paid opener's own inputs")]
pub async fn open_paid(
    options: PaidWorkOptions,
    endpoint: iroh::Endpoint,
    settlement: hellas_kernel::Secp256k1Signer,
    owner: Arc<ClientOwner>,
    funding: SessionFundingOptions,
    job: &Job,
    quote: Option<&PaidQuote>,
    attempt: Option<&mut ExecutionAttempt>,
) -> Result<PaidWorkSession> {
    let attempt = attempt.map(Mutex::new);
    let parts = (options, endpoint, settlement, owner);
    let wanted = (job.clone(), quote.cloned());
    let signing = AtomicBool::new(false);
    crate::node::paid::open_scoped(parts, wanted, attempt.as_ref(), funding, None, &signing).await
}

/// Bind the grant's provider before opening its session.
pub async fn open_grant(
    options: GrantSessionOptions,
    transport: GrantTransport,
    attempt: &mut ExecutionAttempt,
) -> Result<GrantSession> {
    let offer = options.target.offer();
    let target = ExecutionTarget {
        network: offer.network,
        provider: ProviderAddress::of(&offer.provider)
            .map_err(hellas_client::grant::GrantClientError::from)?,
    };
    attempt.check_grant(&options)?;
    attempt.bind_target(target).await?;
    Ok(GrantSession::open(options, transport).await?)
}

pub enum Session<'a> {
    Paid(&'a mut PaidWorkSession),
    Grant(&'a mut GrantSession),
}

impl Session<'_> {
    /// Run one request through the production driver on a session the caller
    /// holds, which a test may drop or corrupt at any step.
    pub async fn execute(
        self,
        request: &WorkRequest,
        terms: ExecutionTerms,
        signer: &ProducerSigningKey,
        observers: ExecutionObservers,
        attempt: Option<&mut ExecutionAttempt>,
    ) -> std::result::Result<Completed, AttemptError> {
        let stop = stop_on(std::future::pending());
        if let (Some(attempt), WorkRequest::Job(input, _)) = (&attempt, request) {
            attempt.matches(input, terms).map_err(pre)?;
        }
        let proposed = Default::default();
        match (self, terms) {
            (Self::Paid(session), ExecutionTerms::Paid { price }) => {
                let context = session.context_for_test();
                let controls = (&*context, None, &stop, observers, &proposed);
                let held = Mutex::new(Some(session));
                run_paid_shared(
                    &held, None, None, true, request, price, signer, controls, attempt,
                )
                .await
            }
            (Self::Grant(session), ExecutionTerms::Grant { resource }) => {
                let context = session.context().clone();
                let controls = (&*context, None, &stop, observers, &proposed);
                let held = Mutex::new(Some(session));
                run_grant_shared(&held, request, resource, controls, attempt).await
            }
            _ => Err(pre(ExecutionError::Identity)),
        }
    }

    pub async fn recover(self, attempt: &mut ExecutionAttempt) -> Result<ExecutionFacts> {
        match self {
            Self::Paid(session) => attempt.recover_paid(session).await,
            Self::Grant(session) => attempt.recover_grant(session).await,
        }
    }
}

/// Buy `job` on `session`, untracked unless given an attempt. An attempt that
/// has already proposed collects exactly that work.
pub async fn buy(
    session: &mut PaidWorkSession,
    job: &Job,
    signer: &ProducerSigningKey,
    observers: ExecutionObservers,
    mut attempt: Option<&mut ExecutionAttempt>,
) -> Result<PaidWorkResult> {
    if let Some(attempt) = attempt.as_deref_mut() {
        attempt.resume_proposal();
    }
    let request = WorkRequest::Job(job.input().clone(), job.source_hints().clone());
    let terms = ExecutionTerms::Paid { price: job.price() };
    let session = Session::Paid(session);
    let done = Box::pin(session.execute(&request, terms, signer, observers, attempt)).await?;
    match done.live {
        Some(ExecutionResult::Paid(result)) => Ok(*result),
        _ => Err(ExecutionError::Identity),
    }
}

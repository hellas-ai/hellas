//! Shared client state. Network waits never hold the journal lock.

use super::*;

/// Borrows a client endpoint for local state and journal operations.
/// Release the guard before waiting on a transport or a chain read.
pub trait ClientChannel: Send {
    /// # Errors
    /// [`EndpointError::Poisoned`] after a panic while holding the endpoint.
    fn client(
        &mut self,
    ) -> impl core::future::Future<
        Output = Result<impl DerefMut<Target = PaidEndpoint> + Send, EndpointError>,
    > + Send;
}

impl ClientChannel for PaidEndpoint {
    async fn client(&mut self) -> Result<impl DerefMut<Target = Self> + Send, EndpointError> {
        Ok(self)
    }
}

/// Shared journal access. The session owner serializes proposal and payment
/// exchanges; result collectors and the observer take only short journal locks.
#[derive(Clone)]
pub struct ClientService {
    pub(super) worker: WorkService,
}

impl ClientService {
    /// Release the journal once the request owner has joined its observer.
    pub async fn close(&mut self) -> Result<(), WorkStoreError> {
        self.worker.close().await
    }

    /// Starts sharing an already opened journal with its observer.
    #[must_use]
    pub fn new(context: commonware_runtime::tokio::Context, mut endpoint: PaidEndpoint) -> Self {
        endpoint.require_observer();
        WorkService::new(context, endpoint).payer()
    }

    /// Serve jobs for the opposite payment lane using this session's journal.
    pub fn worker(&self) -> WorkService {
        self.worker.clone()
    }

    /// Own preparation and its journal decision even if the requesting future ends.
    pub async fn propose(
        &mut self,
        proposal: &JobProposal,
        content: &(
            hellas_store::content::LocalStore,
            hellas_store::content::Scope,
        ),
        proposed: Option<Arc<AtomicBool>>,
    ) -> Result<AcceptWorkRequest, ProposeError> {
        let mut endpoint = self
            .worker
            .endpoint
            .lock_owned()
            .await
            .map_err(|_| EndpointError::Poisoned)?;
        let cancellation = admission::Cancellation::new();
        let mut guard = admission::CancelOnFailure(vec![cancellation.clone()]);
        let proposal = proposal.clone();
        let content = content.clone();
        let now = self.worker.context.current();
        let result = tokio::spawn(async move {
            endpoint
                .propose_owned(&proposal, &content, &cancellation, proposed.as_deref(), now)
                .await
        })
        .await
        .map_err(|_| EndpointError::Poisoned)?;
        guard.0.clear();
        result
    }

    /// Gives the chain task observation authority, never payment authority.
    #[must_use]
    pub fn observer(&self) -> ChannelObserver {
        self.worker.observer.clone()
    }

    /// Reads local accounting without holding a borrow across an await.
    pub async fn with_state<R>(
        &self,
        read: impl FnOnce(&Channel) -> R,
    ) -> Result<R, EndpointError> {
        self.worker.with_state(read).await
    }

    /// Supply the original caller input when replay retained only accounting.
    /// Policy and the existing signed authorization are checked before it is
    /// restored in memory. This neither accepts work nor writes payloads.
    pub async fn restore_input(
        &mut self,
        work_id: Digest,
        ready: &ReadyChannel,
        input: &hellas_rpc::protocol::invocation::PreparedInvocation,
    ) -> Result<(), DeliverError> {
        let mut endpoint = self.worker.endpoint().await?;
        bind(ready, &endpoint.store, &endpoint.signer)?;
        let job = endpoint
            .state()
            .job_by_id(work_id)
            .ok_or(DeliverError::NoSuchJob)?;
        endpoint.state().accepted_facts(job, input)?;
        endpoint.store.restore_client_input(
            work_id,
            input.canonical_bytes().map_err(PaidWorkError::from)?,
        )?;
        Ok(())
    }

    /// Checks the observer's current admission decision locally.
    pub async fn readiness(&self) -> Result<ReadyChannel, EndpointError> {
        self.worker.readiness().await
    }

    /// Commits one payment before its certificate leaves the endpoint,
    /// after waiting for a fresh observation before signing new money.
    /// This low-level method leaves delivery order to the caller. Use
    /// [`admit_payment`] for ordered payment over a transport.
    pub async fn payment(
        &mut self,
        work_id: Digest,
    ) -> Result<AdmitCertificateRequest, PaymentError> {
        self.prepare_payment(|_| work_id)
            .await
            .map(|(_, request)| request)
    }

    pub(super) async fn prepare_payment(
        &self,
        select: impl Fn(&PaidEndpoint) -> Digest,
    ) -> Result<(Digest, AdmitCertificateRequest), PaymentError> {
        // Announced when the call ends, so its own wait never wakes it.
        let _changed = self.worker.endpoint.announce();
        loop {
            let changed = self.worker.endpoint.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let mut endpoint = self.worker.endpoint().await?;
            let work_id = select(&endpoint);
            let now = self.worker.context.current();
            let waiting = endpoint.state().payment(work_id).is_none()
                && !endpoint.state().is_closing()
                && matches!(
                    endpoint.observation.check(now),
                    Err(EndpointError::ObservationStale)
                );
            if !waiting {
                return Ok((work_id, endpoint.pay(work_id, now).await?));
            }
            // Result verification can outlast a confirmation. Let the observer
            // renew it before signing, without holding its journal lock.
            drop(endpoint);
            changed.await;
        }
    }

    /// Applies one certified read under the channel's driver.
    pub async fn observe(&mut self, observed: &ObservedChannel<'_>) -> Result<u64, CatchUpError> {
        self.worker
            .drive()
            .map_err(|_| CatchUpError::Busy)?
            .observe(observed)
            .await
    }
}

impl ClientChannel for ClientService {
    async fn client(
        &mut self,
    ) -> Result<impl DerefMut<Target = PaidEndpoint> + Send, EndpointError> {
        let changed = self.worker.endpoint.announce();
        Ok(Announced {
            endpoint: self.worker.endpoint().await?,
            _changed: changed,
        })
    }
}

/// Raw journal access that wakes the channel's waiters when released.
/// Fields drop in order: the lock is released before the wake.
struct Announced<'a> {
    endpoint: crate::endpoint_lock::EndpointGuard<'a, PaidEndpoint>,
    _changed: crate::endpoint_lock::ChangeNotification,
}

impl Deref for Announced<'_> {
    type Target = PaidEndpoint;
    fn deref(&self) -> &PaidEndpoint {
        &self.endpoint
    }
}

impl DerefMut for Announced<'_> {
    fn deref_mut(&mut self) -> &mut PaidEndpoint {
        &mut self.endpoint
    }
}

#[cfg(test)]
mod proposal_tests {
    use super::*;
    use crate::test_support::channel as fixture;
    use hellas_store::content::{ContentStore as _, *};

    async fn service(root: &std::path::Path) -> (ClientService, DiskStore, u64) {
        let (service, content, capacity) = unobserved_service(root).await;
        service
            .observer()
            .observe_ready(fixture::ready())
            .await
            .unwrap();
        (service, content, capacity)
    }

    async fn unobserved_service(root: &std::path::Path) -> (ClientService, DiskStore, u64) {
        let ready = fixture::ready();
        let input = fixture::bundle(1);
        let bytes = input.canonical_bytes().unwrap();
        let root_bytes = fixture::environment().canonical_bytes().unwrap();
        let authorization = crate::job::propose(
            ready.channel(),
            hellas_kernel::Side::B,
            ready.invocation_policy(),
            ready.fixed_price(),
            &input,
            1,
            fixture::anchor_at(fixture::CURSOR),
        )
        .unwrap();
        let facts = crate::job::check_paid_input(
            ready.channel(),
            &authorization,
            ready.invocation_policy(),
            &input,
        )
        .unwrap();
        let closure = vec![
            ContentRef::for_bytes(&bytes),
            ContentRef::for_bytes(&root_bytes),
        ];
        let capacity = closure.iter().map(|object| object.bytes()).sum::<u64>()
            + facts.max_spool_bytes
            + crate::content::tree_reservation(&closure, facts.max_spool_bytes).unwrap();
        let location = hellas_private::StoreLocation::for_test(root);
        let content = DiskStore::open(
            location.child("content"),
            vec![],
            IndexMode::Resume,
            Some(capacity),
            Reservations::ram(crate::content::DEFAULT_MAX_STAGING_BYTES),
            false,
        )
        .await
        .unwrap();
        let mut store = ChannelStore::open_fixture(
            &location,
            ready.channel().clone(),
            hellas_kernel::Side::A,
            fixture::origin(),
            content.clone(),
            &Secp256k1Verifier::new(),
        )
        .await
        .unwrap();
        content.finish_recovery().await.unwrap();
        fixture::advance(&mut store, fixture::CURSOR).await;
        let service = ClientService::new(
            crate::test_support::context(),
            fixture::endpoint(ready.clone(), store, fixture::client()).unwrap(),
        );
        (service, content, capacity)
    }

    #[tokio::test]
    async fn a_lapsed_confirmation_waits_for_the_observers_next_one() {
        let root = tempfile::tempdir().unwrap();
        let (service, _content, _) = unobserved_service(root.path()).await;
        let observer = service.observer();
        let waiting = tokio::spawn({
            let observer = observer.clone();
            async move { observer.fresh_readiness().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        let ready = fixture::ready();
        observer.observe_ready(ready.clone()).await.unwrap();
        assert_eq!(waiting.await.unwrap(), Ok(ready));
    }

    #[tokio::test]
    async fn failed_retained_output_admission_releases_input_before_the_next_proposal() {
        let root = tempfile::tempdir().unwrap();
        let (mut client, node, capacity) = service(root.path()).await;
        let input = fixture::bundle(1);
        let input_bytes = input.canonical_bytes().unwrap().len() as u64
            + fixture::environment().canonical_bytes().unwrap().len() as u64;
        let foreign = node
            .open_work(
                JobId {
                    channel: Digest::hash(b"other channel"),
                    id: Digest::hash(b"other job"),
                },
                vec![],
                0,
            )
            .await
            .unwrap();
        node.reserve_output(&foreign, capacity - input_bytes)
            .await
            .unwrap();
        let prior = node.stats().unwrap();
        let ram = node.ram_pool().held();
        let source = fixture::program_content().await;
        let error = client
            .propose(
                &JobProposal {
                    prepared_input: input,
                },
                &source,
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ProposeError::Store(WorkStoreError::Content(Error::Capacity))
        ));
        assert_eq!(node.stats().unwrap().used, prior.used);
        assert_eq!(node.stats().unwrap().outstanding, prior.outstanding);
        assert_eq!(node.ram_pool().held(), ram);
        assert_eq!(
            client
                .with_state(|state| state.jobs().count())
                .await
                .unwrap(),
            0
        );
        node.end_work(&foreign).await.unwrap();
        client
            .propose(
                &JobProposal {
                    prepared_input: fixture::bundle(2),
                },
                &source,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            client
                .with_state(|state| state.jobs().count())
                .await
                .unwrap(),
            1
        );
        node.close().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cancelled_proposal_keeps_owning_admission_until_exact_cleanup_finishes() {
        let root = tempfile::tempdir().unwrap();
        let (mut client, node, _) = service(root.path()).await;
        let source = fixture::program_content().await;
        let (entered, waiting) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let blocked = Arc::new(std::sync::Mutex::new(blocked));
        let once = Arc::new(AtomicBool::new(true));
        let bound = Scope::Owner.bind(
            move || {
                let blocked = blocked.clone();
                let entered = entered.clone();
                let once = once.clone();
                async move {
                    Ok(move || {
                        if once.swap(false, Ordering::AcqRel) {
                            entered.send(()).unwrap();
                            blocked.lock().unwrap().recv().unwrap();
                        }
                        Ok(())
                    })
                }
            },
            std::future::pending,
        );
        let holding = node.clone();
        let hold = tokio::spawn(async move {
            holding.pins(&bound, "", Cursor::default()).await.unwrap();
        });
        waiting.recv().unwrap();
        let observer = client.observer();
        let proposal = JobProposal {
            prepared_input: fixture::bundle(1),
        };
        let mut request = Box::pin(client.propose(&proposal, &source, None));
        assert!(futures::poll!(request.as_mut()).is_pending());
        drop(request);
        let mut observed = Box::pin(observer.with_state(|state| state.jobs().count()));
        assert!(
            futures::poll!(observed.as_mut()).is_pending(),
            "owned proposal still holds the writer"
        );
        release.send(()).unwrap();
        hold.await.unwrap();
        assert_eq!(observed.await.unwrap(), 0);
        assert_eq!(node.stats().unwrap().used, 0);
        assert_eq!(node.stats().unwrap().outstanding, 0);
        assert_eq!(node.ram_pool().held(), 0);
        client
            .propose(
                &JobProposal {
                    prepared_input: fixture::bundle(2),
                },
                &source,
                None,
            )
            .await
            .unwrap();
        node.close().await;
    }
}

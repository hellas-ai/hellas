use super::*;
use futures::StreamExt;
use hellas_rpc::{call::ResponseStream, pb::content as pb, services::content::ContentHandler};
use hellas_store::content::{
    ContentService, ContentStore, Error, LocalStore, RemoteStore, Scope, ScopeKind, VerifiedReader,
};

pub(super) fn content_refusal(error: Error) -> Refusal {
    let code = match error {
        Error::Conflict => WorkRefusal::Conflict,
        Error::Io(_) => WorkRefusal::Unavailable,
        Error::Capacity => WorkRefusal::Declined,
        _ => WorkRefusal::Invalid,
    };
    Refusal::new(code, error.to_string())
}
use crate::content::upload_status as status;
// The existing carrier callback checks paid rights under the endpoint writer,
// releasing that writer on Pending. Scope's effect binding is still called only by Core.
struct ContentWrite {
    endpoint: Arc<crate::endpoint_lock::EndpointLock<PaidEndpoint>>,
    authorization: WorkAuthorization,
    connection: admission::Cancellation,
    denied: bool,
    work: Digest,
    reservation: u64,
    changes: Arc<tokio::sync::Notify>,
    changed: futures::future::BoxFuture<'static, ()>,
    cancelled: futures::future::BoxFuture<'static, ()>,
    waiting: Option<
        futures::future::BoxFuture<
            'static,
            Result<crate::endpoint_lock::OwnedEndpointGuard<PaidEndpoint>, ()>,
        >,
    >,
}
impl ContentWrite {
    fn new(
        host: &WorkService,
        scope: &Scope,
        authorization: WorkAuthorization,
        connection: admission::Cancellation,
    ) -> Self {
        let ScopeKind::Work {
            job, reservation, ..
        } = scope.kind
        else {
            unreachable!()
        };
        let cancellation = connection.clone();
        Self {
            endpoint: host.endpoint.clone(),
            authorization,
            connection,
            denied: false,
            work: job.id,
            reservation,
            changes: host.endpoint.changed().clone(),
            changed: Box::pin(host.endpoint.changed().clone().notified_owned()),
            cancelled: Box::pin(async move { cancellation.cancelled().await }),
            waiting: None,
        }
    }
}
impl hellas_wire::WriteAuthorization for ContentWrite {
    fn poll_write(
        &mut self,
        cx: &mut std::task::Context<'_>,
        write: &mut dyn FnMut(
            &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<usize>>,
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        let denied = || {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "paid content scope ended",
            )
        };
        if self.denied || self.cancelled.as_mut().poll(cx).is_ready() {
            self.denied = true;
            self.waiting = None;
            return Poll::Ready(Err(denied()));
        }
        while self.changed.as_mut().poll(cx).is_ready() {
            self.changed = Box::pin(self.changes.clone().notified_owned());
        }
        let waiting = self.waiting.get_or_insert_with(|| {
            let endpoint = self.endpoint.clone();
            Box::pin(async move { endpoint.lock_owned().await })
        });
        let held = match waiting.as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(held)) => held,
            Poll::Ready(Err(())) => {
                self.denied = true;
                self.waiting = None;
                return Poll::Ready(Err(denied()));
            }
        };
        self.waiting = None;
        if self.connection.is_cancelled()
            || !held.store.has_content_scope(self.work, self.reservation)
            || held.check_upload_authority(&self.authorization).is_err()
        {
            self.denied = true;
            return Poll::Ready(Err(denied()));
        }
        write(cx)
    }
}
impl PaidEndpoint {
    pub(super) async fn retain_proposal(
        &mut self,
        work: Digest,
        authorization: &WorkAuthorization,
        prepared: &PreparedInvocation,
        policy: &hellas_rpc::protocol::invocation::InvocationPolicy,
        facts: hellas_rpc::protocol::invocation::AdmissionFacts,
        source: &(LocalStore, Scope),
    ) -> Result<(), ProposeError> {
        if !authorization.retention.should_retain() {
            return Ok(());
        }
        let manifest = prepared.manifest();
        let root = if manifest.model().is_none() {
            bytes::Bytes::new()
        } else {
            crate::content::root(&source.0, &source.1, manifest.root()).await?
        };
        let closure = crate::job::content_closure(
            policy,
            manifest,
            &root,
            crate::model::work::rpc_content(authorization.input_content),
        )?;
        let mut share = vec![crate::model::work::rpc_content(authorization.input_content)];
        let mut readers = Vec::new();
        for reference in closure {
            if reference == crate::model::work::rpc_content(authorization.input_content) {
                continue;
            }
            if let Some(reader) = source.0.open_verified(&source.1, reference, None).await? {
                share.push(reference);
                readers.push((reference, reader));
            }
        }
        let (store, scope) = self
            .store
            .open_content(
                work,
                hellas_rpc::Retention::from(authorization.retention.should_retain()),
                share,
                policy.limits.max_upload_bytes,
            )
            .await?;
        self.store
            .reserve_retained(work, facts.max_spool_bytes)
            .await?;
        crate::content::upload_bytes(
            &store,
            &scope,
            &prepared.canonical_bytes().map_err(PaidWorkError::from)?,
            None,
        )
        .await?;
        for (reference, reader) in readers {
            let mut upload = store.upload(&scope, reference, None).await?;
            if !upload.complete() {
                upload
                    .copy_from(reader, &self.store.content_store().ram_pool())
                    .await?;
            }
        }
        Ok(())
    }
}

pub(super) async fn transfer_proposal<T>(
    transport: T,
    endpoint: &mut impl ClientChannel,
    request: AcceptWorkRequest,
    source: &(LocalStore, Scope),
    hints: &hellas_store::content::SourceHints,
) -> Result<Digest, ProposeError>
where
    T: StreamTransport + Clone + Send + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
    T::Stream: 'static,
{
    let exporter = transport
        .context()
        .open_exporter
        .ok_or(ProposeError::Malformed("upload connection exporter"))?;
    let authorization = <WorkAuthorization as PrivateRecord>::decode(&request.authorization)?;
    let (work, prepared, pool, retained) = {
        let mut client = endpoint.client().await?;
        let work = work_id(client.state().channel(), &authorization);
        client.load_retained_input(work).await?;
        let job = client
            .state()
            .job_by_id(work)
            .ok_or(ProposeError::NoOpenJob)?;
        let prepared = PreparedInvocation::from_canonical_bytes(
            job.prepared_input(),
            crate::content::MAX_CONTENT_BYTES,
        )
        .map_err(PaidWorkError::from)?;
        (
            work,
            prepared,
            client.store.content_store().ram_pool(),
            client.store.recoverable_content(work)?,
        )
    };
    let source = retained.as_ref().unwrap_or(source);
    let manifest = prepared.manifest();
    let policy = hellas_rpc::protocol::invocation::InvocationPolicy::from_canonical_bytes(
        prepared.application_policy.as_bytes(),
    )
    .map_err(PaidWorkError::from)?;
    let root = if manifest.model().is_none() {
        None
    } else {
        Some(crate::content::root(&source.0, &source.1, manifest.root()).await?)
    };
    let closure = crate::job::content_closure(
        &policy,
        manifest,
        root.as_deref().unwrap_or_default(),
        crate::model::work::rpc_content(authorization.input_content),
    )?;
    let mut opening = pb::WorkOpening {
        signed_opening: request.encode_to_vec(),
        manifest: manifest.canonical_bytes(),
        root: root.as_ref().map(|bytes| {
            let root = ContentRef::for_bytes(bytes);
            pb::ContentRef {
                id: root.id().as_bytes().to_vec(),
                bytes: root.bytes(),
            }
        }),
        binding_signature: vec![],
    };
    opening.binding_signature = endpoint
        .client()
        .await?
        .signer
        .sign(signing_hash(crate::job::opening_digest(
            &opening, &exporter,
        )))
        .as_bytes()
        .to_vec();
    let client = WorkClientImpl::new(transport.clone());
    // A prior acceptance needs no content transfer, including after restart or
    // input expiry. The precheck does not create a new acceptance from missing bytes.
    if retained.is_some() {
        let response = client.accept_work(request.clone()).await?;
        if matches!(response.outcome, Some(Outcome::Accepted(_))) {
            return endpoint.client().await?.accepted(&response).await;
        }
    }
    let remote = RemoteStore::new(transport, pool)
        .with_opening(opening)
        .with_source_hints(hints);
    let remote_scope = Scope::work(
        hellas_store::content::JobId {
            channel: authorization.channel_id,
            id: work,
        },
        closure.clone(),
        0,
    );
    let first = root
        .as_ref()
        .map(|bytes| ContentRef::for_bytes(bytes))
        .unwrap_or(crate::model::work::rpc_content(authorization.input_content));
    let prepared_bytes: bytes::Bytes = prepared
        .canonical_bytes()
        .map_err(PaidWorkError::from)?
        .into();
    let transferred = async {
        for reference in std::iter::once(first)
            .chain(closure.into_iter().filter(|reference| *reference != first))
        {
            let reader = if reference == crate::model::work::rpc_content(authorization.input_content) {
                Some(VerifiedReader::Memory(std::io::Cursor::new(
                    prepared_bytes.clone(),
                )))
            } else if matches!(&source.1.kind, ScopeKind::Work { closure, .. } if !closure.contains(&reference)) {
                // A retained client share excludes provider-held assets. Probe
                // the signed remote closure without reading outside that share.
                None
            } else {
                source.0.open_verified(&source.1, reference, None).await?
            };
            remote
                .upload_reader(&remote_scope, reference, None, reader)
                .await?;
        }
        remote.finish_uploads().await?;
        Ok::<_, Error>(())
    }
    .await;
    if let Err(error) = transferred {
        let response = client.accept_work(request.clone()).await?;
        // Preserve a fresh authority answer. Missing upload bytes may
        // also produce Invalid, so that ambiguous refusal keeps the transfer error.
        if matches!(&response.outcome, Some(Outcome::Accepted(_)))
            || matches!(
                &response.outcome,
                Some(Outcome::Refused(refusal))
                    if WorkRefusal::from_code(refusal.code)
                        .is_some_and(|code| code != WorkRefusal::Invalid)
            )
        {
            return endpoint.client().await?.accepted(&response).await;
        }
        return Err(error.into());
    }
    #[cfg(feature = "test-support")]
    crate::test_support::paid_step("before-send");
    let response = client.accept_work(request).await?;
    #[cfg(feature = "test-support")]
    crate::test_support::paid_step("acceptance-reply");
    endpoint.client().await?.accepted(&response).await
}

impl PaidEndpoint {
    fn check_content_authority(
        &self,
        authorization: &WorkAuthorization,
        now: SystemTime,
    ) -> Result<(), Error> {
        self.check_upload_authority(authorization)?;
        self.observation.check(now).map_err(|_| Error::Denied)
    }

    // Staging signed input grants no execution or result access. Its only wire
    // responses are upload acknowledgements, so certified freshness is required
    // at acceptance/execution, not for this bounded, connection-owned reservation.
    fn check_upload_authority(&self, authorization: &WorkAuthorization) -> Result<(), Error> {
        if authorization.worker != self.state().side() {
            return Err(Error::Denied);
        }
        self.store.check_authority().map_err(|_| Error::Denied)?;
        let work = work_id(self.state().channel(), authorization);
        if self.state().terminal_by_id(work).is_some() || self.state().edge_consumed().is_some() {
            return Err(Error::Denied);
        }
        if self.observation.unavailable() {
            return Err(Error::Denied);
        }
        if let Some(job) = self
            .state()
            .job_by_id(work)
            .filter(|job| job.provider_signature().is_some())
        {
            if job.authorization() != authorization
                || job.result().is_some()
                || self.state().cursor().0
                    > self
                        .state()
                        .channel()
                        .deadlines(authorization)
                        .map_err(|_| Error::Denied)?
                        .terminal
                        .get()
            {
                return Err(Error::Denied);
            }
        } else {
            if !self.accepting || self.state().is_closing() {
                return Err(Error::Denied);
            }
            let ready = self.ready.as_ref().ok_or(Error::Denied)?;
            crate::job::check_authorization(
                ready.channel(),
                authorization,
                ready.invocation_policy(),
                ready.fixed_price(),
                self.state().cursor().0,
            )
            .map_err(|_| Error::Denied)?;
        }
        Ok(())
    }
}

impl WorkService {
    #[cfg(any(test, feature = "test-support"))]
    pub async fn content_upload_count(&self) -> Result<usize, WireStatus> {
        Ok(self
            .endpoint()
            .await
            .map_err(status)?
            .store
            .contents
            .values()
            .filter(|(_, _, upload)| upload.is_some())
            .count())
    }
    #[cfg(any(test, feature = "test-support"))]
    pub async fn completed_content_upload(&self, work: Digest) -> Result<bool, WireStatus> {
        Ok(self
            .endpoint()
            .await
            .map_err(status)?
            .store
            .contents
            .get(&work)
            .and_then(|content| content.2)
            .is_some_and(|upload| !upload.active))
    }
    pub(super) fn content_scope(&self, scope: Scope, authorization: WorkAuthorization) -> Scope {
        self.bound_content_scope(scope, authorization, None)
    }
    fn bound_content_scope(
        &self,
        scope: Scope,
        authorization: WorkAuthorization,
        connection: Option<admission::Cancellation>,
    ) -> Scope {
        let (channel, work, reservation) = match &scope.kind {
            ScopeKind::Work {
                job, reservation, ..
            } => (job.channel, job.id, *reservation),
            _ => return scope,
        };
        let endpoint = self.endpoint.clone();
        let service = self.clone();
        let check_context = self.context.clone();
        let check_connection = connection.clone();
        scope.bind(move || {
            let endpoint = endpoint.clone();
            let context = check_context.clone();
            let connection = check_connection.clone();
            async move {
                let held = endpoint.lock_owned().await.map_err(|_| Error::Denied)?;
                Ok(move || {
                    if connection.as_ref().is_some_and(admission::Cancellation::is_cancelled) { return Err(Error::Denied); }
                    if held.state().channel().id() != channel || work_id(held.state().channel(), &authorization) != work || !held.store.has_content_scope(work, reservation) { return Err(Error::Denied); }
                    if connection.is_some() {
                        held.check_upload_authority(&authorization)
                    } else {
                        held.check_content_authority(&authorization, context.current())
                    }
                })
            }
        }, move || {
            let connection = connection.clone();
            let service = service.clone();
            async move {
            let cancelled = async { match &connection { Some(connection) => connection.cancelled().await, None => std::future::pending().await } };
            tokio::pin!(cancelled);
            loop {
                let changed = service.endpoint.changed().notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let expires = {
                    let Ok(endpoint) = service.endpoint().await else { return; };
                    let work = work_id(endpoint.state().channel(), &authorization);
                    if !endpoint.store.has_content_scope(work, reservation) || endpoint.check_upload_authority(&authorization).is_err() { return; }
                    if connection.is_some() { None } else {
                        let now = service.context.current();
                        if endpoint.check_content_authority(&authorization, now).is_err() { return; }
                        Some(now + endpoint.observation.remaining(now))
                    }
                };
                let expiry = async { match expires { Some(deadline) => service.context.sleep_until(deadline).await, None => std::future::pending().await } };
                tokio::select! { biased; _ = &mut cancelled => return, _ = changed => {}, _ = expiry => {} }
            }
            }
        })
    }
    fn pending_content_cleanup(&self, scope: &Scope) -> admission::CancelOnFailure {
        let ScopeKind::Work {
            job, reservation, ..
        } = &scope.kind
        else {
            unreachable!()
        };
        let (work, reservation) = (job.id, *reservation);
        let host = self.clone();
        admission::CancelOnFailure(vec![admission::Cancellation::with_cleanup(move || {
            let host = host.clone();
            tokio::spawn(async move {
                host.discard_pending_content(work, reservation).await;
            });
        })])
    }
    async fn discard_pending_content(&self, work: Digest, reservation: u64) {
        let _changed = self.endpoint.announce();
        match self.endpoint().await {
            Err(error) => tracing::warn!(%error, "unaccepted content could not be discarded"),
            Ok(mut endpoint) => {
                let store = &mut endpoint.store;
                let cleaned = store.discard_unaccepted_content(work, reservation).await;
                if (cleaned.is_ok() || store.check_authority().is_err())
                    && store.has_content_scope(work, reservation)
                    && let Some(content) = store.contents.get_mut(&work)
                {
                    content.2 = None;
                }
            }
        }
    }

    pub async fn upload_stream(
        &self,
        requests: hellas_store::content::UploadRequests,
        context: TransportContext,
        connection: admission::Cancellation,
    ) -> Result<ResponseStream<pb::UploadResponse>, WireStatus> {
        self.upload_opened(
            crate::content::WorkUpload::read(requests, &context).await?,
            context,
            connection,
        )
        .await
    }

    pub async fn upload_opened(
        &self,
        upload: crate::content::WorkUpload,
        context: TransportContext,
        connection: admission::Cancellation,
    ) -> Result<ResponseStream<pb::UploadResponse>, WireStatus> {
        self.upload_opened_with_anchor(upload, context, connection, |_| {
            core::future::ready(super::AnchorCertification::NotCertified)
        })
        .await
    }

    /// Authenticates an ahead anchor before waiting for the local observer.
    pub async fn upload_opened_with_anchor<F, Fut>(
        &self,
        upload: crate::content::WorkUpload,
        context: TransportContext,
        connection: admission::Cancellation,
        verify_anchor: F,
    ) -> Result<ResponseStream<pb::UploadResponse>, WireStatus>
    where
        F: FnOnce(WorkAnchor) -> Fut,
        Fut: Future<Output = super::AnchorCertification>,
    {
        let (opening, request, exporter, hints, requests) = upload.into_parts();
        let mut endpoint = self
            .endpoint
            .lock_owned()
            .await
            .map_err(|_| status(Error::Denied))?;
        let (authorization, _, work) = endpoint
            .authenticate_proposal(&request)
            .map_err(|error| status(error.reason))?;
        let signature =
            signature(&opening.binding_signature).ok_or_else(|| status(Error::Denied))?;
        if !Secp256k1Verifier::new().verify_sig(
            signature,
            endpoint
                .state()
                .channel()
                .signer(endpoint.state().side().other()),
            signing_hash(crate::job::opening_digest(&opening, &exporter)),
        ) {
            return Err(status(Error::Denied));
        }
        let anchor = authorization.anchor;
        if anchor.height.get() > endpoint.state().cursor().0 {
            drop(endpoint);
            tokio::select! {
                biased;
                () = connection.cancelled() => return Err(status(Error::Denied)),
                result = async {
                    match verify_anchor(anchor).await {
                        super::AnchorCertification::Certified => {}
                        super::AnchorCertification::TimedOut => return Err(super::anchor_timeout()),
                        super::AnchorCertification::NotCertified => {
                            return Err(status(Error::Denied));
                        }
                        super::AnchorCertification::Unavailable => {
                            return Err(WireStatus::new(
                                hellas_wire::WireCode::Unavailable,
                                "no certified source could check the proposal anchor",
                            ));
                        }
                    }
                    if !self.wait_for_anchor(anchor).await.map_err(status)? {
                        return Err(super::anchor_timeout());
                    }
                    Ok(())
                } => result?,
            }
            endpoint = self
                .endpoint
                .lock_owned()
                .await
                .map_err(|_| status(Error::Denied))?;
        }
        let host = self.clone();
        let opening_connection = connection.clone();
        // Admission and map insertion outlive a cancelled RPC together; dropping
        // the detached result then runs cleanup for the actual completed scope.
        let (authorization, manifest, policy, facts, store, scope, fresh, cleanup, generation) =
            tokio::spawn(async move {
                endpoint
                    .check_upload_authority(&authorization)
                    .map_err(status)?;
                let policy = endpoint
                    .ready
                    .as_ref()
                    .ok_or_else(|| status(Error::Denied))?
                    .invocation_policy()
                    .clone();
                let (manifest, facts, root) = crate::job::check_content_opening(
                    (&authorization).into(),
                    &policy,
                    &opening,
                    &request.prepared_input,
                )
                .map_err(status)?;
                if facts.retention.should_retain() != authorization.retention.should_retain() {
                    return Err(status(Error::Denied));
                }
                let first_object =
                    root.unwrap_or(crate::model::work::rpc_content(authorization.input_content));
                if endpoint
                    .state()
                    .job_by_id(work)
                    .is_some_and(|job| job.provider_signature().is_some())
                {
                    return Err(WireStatus::new(
                        hellas_wire::WireCode::AlreadyExists,
                        "work is already accepted",
                    ));
                }
                let upload = endpoint
                    .store
                    .contents
                    .get(&work)
                    .and_then(|content| content.2);
                if upload.is_some_and(|u| u.exporter != exporter || u.active) {
                    return Err(status(Error::Conflict));
                }
                if opening_connection.is_cancelled() {
                    return Err(status(Error::Denied));
                }
                endpoint
                    .store
                    .make_room_for_upload(work)
                    .await
                    .map_err(status)?;
                let fresh = upload.is_none();
                let (store, scope) = endpoint
                    .store
                    .open_content(
                        work,
                        hellas_rpc::Retention::from(authorization.retention.should_retain()),
                        vec![first_object],
                        policy.limits.max_upload_bytes,
                    )
                    .await
                    .map_err(status)?;
                let cleanup = host.pending_content_cleanup(&scope);
                let generation = endpoint.store.next_upload_generation();
                let (_, _, upload) = endpoint
                    .store
                    .contents
                    .get_mut(&work)
                    .ok_or_else(|| status(Error::Denied))?;
                *upload = Some(UploadState {
                    exporter,
                    generation,
                    active: true,
                    refused: false,
                });
                Ok::<_, WireStatus>((
                    authorization,
                    manifest,
                    policy,
                    facts,
                    store,
                    scope,
                    fresh,
                    cleanup,
                    generation,
                ))
            })
            .await
            .map_err(|_| status(Error::Denied))??;
        let ScopeKind::Work {
            job, reservation, ..
        } = scope.kind
        else {
            unreachable!()
        };
        let id = job.id;
        let scope = self.bound_content_scope(scope, authorization, Some(connection.clone()));
        if fresh {
            let monitor = scope.clone();
            let host = self.clone();
            tokio::spawn(async move {
                monitor.ended().await;
                host.discard_pending_content(id, reservation).await;
            });
        }
        let writer = hellas_wire::WriteAuthority::new(ContentWrite::new(
            self,
            &scope,
            authorization,
            connection.clone(),
        ));
        let service =
            ContentService::new(Arc::new(store), scope).with_write_authority(writer.clone());
        let mut replies = service.upload(requests, context).await?;
        let host = self.clone();
        Ok(ResponseStream::new(async_stream::try_stream! {
            let mut cleanup = cleanup;
            let mut widened = false;
            while let Some(reply) = replies.next().await {
                let reply = reply?;
                if !widened && reply.complete {
                    let closure = crate::content::stage_work(&service, &policy, &manifest, crate::model::work::rpc_content(authorization.input_content), &hints, hellas_store::content::HintCaller::Paid).await?;
                    let _changed = host.endpoint.announce();
                    let mut endpoint = host.endpoint().await.map_err(status)?;
                    endpoint.check_upload_authority(&authorization).map_err(status)?;
                    if endpoint.store.upload_generation(id) != Some(generation) {Err(status(Error::Denied))?;}
                    let (_, scope) = endpoint.store.widen_content(id, closure, policy.limits.max_upload_bytes).await.map_err(status)?;
                    if authorization.retention.should_retain() { endpoint.store.reserve_retained(id, facts.max_spool_bytes).await.map_err(status)?; }
                    service.replace_scope(host.bound_content_scope(scope, authorization, Some(connection.clone())))?;
                    widened = true;
                }
                yield reply;
            }
            {
                let _changed = host.endpoint.announce();
                let mut endpoint = host.endpoint().await.map_err(status)?;
                let (local, scope) = endpoint.store.invocation_content(id).map_err(status)?;
                local.require_complete(&scope, None).await.map_err(status)?;
                if endpoint.store.upload_generation(id) != Some(generation) { Err(status(Error::Denied))?; }
                endpoint.store.contents.get_mut(&id).and_then(|content|content.2.as_mut()).ok_or_else(||status(Error::Denied))?.active = false;
            }
            cleanup.0.clear();
        }).with_write_authority(writer))
    }
}

#[cfg(test)]
mod carrier_tests {
    use super::*;
    use crate::test_support::channel as fixture;
    use hellas_wire::WriteAuthorization as _;
    use std::task::{Context, Poll};

    #[tokio::test]
    async fn a_successful_carrier_write_leaves_no_dormant_authority_waiter() {
        let root = tempfile::tempdir().unwrap();
        let ready = fixture::ready();
        let endpoint = fixture::endpoint(
            ready.clone(),
            fixture::store_at(root.path(), &ready, hellas_kernel::Side::B, fixture::CURSOR).await,
            fixture::provider(),
        )
        .unwrap();
        let service = WorkService::new(crate::test_support::context(), endpoint);
        let authorization = fixture::authorization();
        let work = work_id(ready.channel(), &authorization);
        let scope = service
            .endpoint()
            .await
            .unwrap()
            .store
            .open_content(
                work,
                hellas_rpc::Retention::from(authorization.retention.should_retain()),
                vec![],
                0,
            )
            .await
            .unwrap()
            .1;
        let connection = admission::Cancellation::new();
        let scope = service.bound_content_scope(scope, authorization, Some(connection.clone()));
        let mut writer = ContentWrite::new(&service, &scope, authorization, connection);
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            writer.poll_write(&mut cx, &mut |_| Poll::Ready(Ok(0))),
            Poll::Ready(Ok(0))
        ));
        let held = service.endpoint().await.unwrap();
        assert!(
            writer
                .poll_write(&mut cx, &mut |_| panic!("writer held"))
                .is_pending()
        );
        service.endpoint.changed().notify_waiters();
        assert!(
            writer
                .poll_write(&mut cx, &mut |_| panic!("writer still held"))
                .is_pending()
        );
        drop(held);
        assert!(matches!(
            writer.poll_write(&mut cx, &mut |_| Poll::Ready(Ok(1))),
            Poll::Ready(Ok(1))
        ));
        // A native carrier need not poll this callback again until its next ACK.
        // Producing that ACK must be able to acquire the same actual writer.
        drop(service.endpoint().await);
        drop(writer);
    }
}

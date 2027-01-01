//! Streaming delivery over the existing authorization and payment lifecycle.
use super::*;
use crate::model::work::decode_transcript;
use futures::StreamExt;
use hellas_rpc::pb::work::{WorkStreamEvent, work_stream_event};
use hellas_rpc::protocol::invocation::output;
use std::collections::BTreeMap;
use std::sync::{MutexGuard, PoisonError};
use tokio::sync::watch;

/// Receives a running job's signed output prefix, one event at a time. Work
/// run through this crate never passes it the terminal or failure event.
pub type PaidProgress = Arc<dyn Fn(OutputEventEnvelope) -> Result<(), BackendFault> + Send + Sync>;
pub type PaidResultStream = hellas_rpc::call::ResponseStream<WorkStreamEvent>;

/// What a running job has produced so far, and the facts that bound it.
#[derive(Debug)]
pub(super) struct Progress {
    stop: admission::Cancellation,
    facts: AdmissionFacts,
    events: Vec<OutputEventEnvelope>,
    size: TranscriptSize,
}

impl Progress {
    fn append(&mut self, event: OutputEventEnvelope) -> Result<(), BackendFault> {
        let size = self
            .size
            .appended(&event)
            .map_err(BackendFault::caused_by)?;
        let bytes = size.encoded_len().map_err(BackendFault::caused_by)? as u64;
        if bytes > self.facts.max_spool_bytes || size.events >= self.facts.max_output_events {
            return Err(BackendFault::caused_by(output::OutputError::Limit));
        }
        self.size = size;
        self.events.push(event);
        Ok(())
    }
}

/// The output of every job this process is running.
#[derive(Clone, Default)]
pub(super) struct LiveJobs(Arc<Mutex<BTreeMap<Digest, watch::Receiver<Progress>>>>);

impl LiveJobs {
    pub(super) fn stop(&self, work: Digest) {
        if let Some(job) = self.lock().get(&work) {
            job.borrow().stop.cancel();
        }
    }

    /// Each step under this lock is one map operation, so a panic elsewhere
    /// cannot leave the map half changed.
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Digest, watch::Receiver<Progress>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The running side of one job's live output. An event wakes only the streams
/// that deliver this job. The output goes when the run does, however it ends.
pub(super) struct LiveRun {
    jobs: LiveJobs,
    work_id: Digest,
    output: watch::Sender<Progress>,
}

impl LiveRun {
    pub(super) fn publish(&self, event: OutputEventEnvelope) -> Result<(), BackendFault> {
        let mut appended = Ok(());
        self.output.send_if_modified(|progress| {
            appended = progress.append(event);
            appended.is_ok()
        });
        appended
    }
}

impl Drop for LiveRun {
    fn drop(&mut self) {
        self.jobs.lock().remove(&self.work_id);
    }
}

/// What an authorized stream delivers next.
enum Output {
    Finished(Box<Delivery>),
    Running(watch::Receiver<Progress>),
}

fn stream_refusal(error: DeliverError) -> WorkStreamEvent {
    WorkStreamEvent {
        outcome: Some(work_stream_event::Outcome::Refused(refused(error))),
    }
}

// DAG-CBOR arrays encode each member independently; only the array header
// changes as events arrive. Count each envelope once instead of re-encoding
// the entire prefix for every output event. This preserves the wire format.
#[derive(Clone, Copy, Debug, Default)]
struct TranscriptSize {
    events: u64,
    members: usize,
}

impl TranscriptSize {
    fn appended(self, event: &OutputEventEnvelope) -> Result<Self, PaidWorkError> {
        let overflow = || PaidWorkError::Overflow {
            field: "transcript length",
        };
        let bytes = hellas_rpc::value::canonical_dag_cbor(event)
            .map_err(|error| PaidWorkError::Transcript(error.to_string()))?;
        Ok(Self {
            events: self.events.checked_add(1).ok_or_else(overflow)?,
            members: self.members.checked_add(bytes.len()).ok_or_else(overflow)?,
        })
    }

    fn encoded_len(self) -> Result<usize, PaidWorkError> {
        self.members
            .checked_add(transcript_header(self.events))
            .ok_or(PaidWorkError::Overflow {
                field: "transcript length",
            })
    }
}

fn transcript_header(events: u64) -> usize {
    let mut header = hellas_rpc::value::DagCborEncoder::new();
    header.array(events);
    header.into_bytes().len()
}

/// The size of the frame that carries one event as its whole transcript.
fn frame_len(envelope: usize, terminal: bool) -> usize {
    let transcript = vec![0; transcript_header(1) + envelope];
    let outcome = if terminal {
        work_stream_event::Outcome::Terminal(hellas_rpc::pb::work::WorkStreamTerminal {
            result: vec![0; WorkResult::ENCODED_SIZE],
            provider_signature: vec![0; Sig::LENGTH],
            terminal_transcript: transcript,
        })
    } else {
        work_stream_event::Outcome::Prefix(transcript)
    };
    WorkStreamEvent {
        outcome: Some(outcome),
    }
    .encoded_len()
}

/// What a grant's delivery cache reserves for one event: its payload as a CBOR
/// integer array, at most two bytes per byte, and its envelope.
pub fn grant_event_bytes(payload: usize) -> usize {
    payload.saturating_mul(2).saturating_add(1024)
}

/// Bounds a result by the frames that deliver it, and by what `cache_charge`
/// reserves for each event where a grant retains them.
pub fn output_budget(
    facts: AdmissionFacts,
    cache_charge: Option<fn(usize) -> usize>,
) -> Result<output::OutputBudget, output::OutputError> {
    output::OutputBudget::new(facts, frame_len, cache_charge)
}

// The terminal authenticates the complete stream without repeating it in one frame.
pub(super) fn result_frames<'a>(
    result: &'a WorkResult,
    signature: &'a Sig,
    events: &'a [OutputEventEnvelope],
    frame_limit: u32,
) -> impl Iterator<Item = Result<WorkStreamEvent, PaidWorkError>> + 'a {
    let prefixes = &events[..events.len().saturating_sub(1)];
    prefix_batches(prefixes, frame_limit)
        .map(|batch| {
            Ok(WorkStreamEvent {
                outcome: Some(work_stream_event::Outcome::Prefix(encode_transcript(
                    batch,
                )?)),
            })
        })
        .chain(events.last().into_iter().map(|event| {
            Ok(WorkStreamEvent {
                outcome: Some(work_stream_event::Outcome::Terminal(
                    hellas_rpc::pb::work::WorkStreamTerminal {
                        result: result.encode(),
                        provider_signature: signature.as_bytes().to_vec(),
                        terminal_transcript: encode_transcript(std::slice::from_ref(event))?,
                    },
                )),
            })
        }))
}
fn prefix_batches(
    mut events: &[OutputEventEnvelope],
    frame_limit: u32,
) -> impl Iterator<Item = &[OutputEventEnvelope]> {
    std::iter::from_fn(move || {
        if events.is_empty() {
            return None;
        }
        let mut count = 0;
        let mut size = TranscriptSize::default();
        for event in events {
            let Ok(next) = size.appended(event) else {
                break;
            };
            let Ok(bytes) = next.encoded_len() else {
                break;
            };
            // WorkStreamEvent.prefix is length-delimited protobuf field 1.
            let frame_bytes = prost::encoding::key_len(1)
                + prost::encoding::encoded_len_varint(bytes as u64)
                + bytes;
            if frame_bytes > (frame_limit as usize).min(64 * 1024) {
                break;
            }
            count += 1;
            size = next;
        }
        // An oversized or unencodable single event is returned for the caller
        // to reject, rather than silently dropping it or stalling the iterator.
        let count = count.max(1);
        let (batch, rest) = events.split_at(count);
        events = rest;
        Some(batch)
    })
}
impl PaidEndpoint {
    /// The facts this job was accepted under, from its retained input.
    async fn job_facts(&mut self, work_id: Digest) -> Result<AdmissionFacts, DeliverError> {
        self.store.load_retained_input(work_id).await?;
        let job = self
            .state()
            .job_by_id(work_id)
            .ok_or(DeliverError::NoSuchJob)?;
        let input = PreparedInvocation::from_canonical_bytes(
            job.prepared_input(),
            crate::content::MAX_CONTENT_BYTES,
        )
        .map_err(PaidWorkError::from)?;
        Ok(self.state().accepted_facts(job, &input)?.1)
    }

    /// Checks who asks, on this connection: a work id by itself authorizes
    /// nobody.
    pub(super) fn authenticate(
        &self,
        route: Option<&hellas_rpc::pb::work::WorkRoute>,
        signed: &[u8],
        digest: Digest,
    ) -> Result<(), DeliverError> {
        let channel = self.state().channel();
        if !route.is_some_and(|r| r.selects_payment(channel.id())) {
            return Err(DeliverError::Malformed("channel route"));
        }
        let signature = signature(signed).ok_or(DeliverError::Malformed("client signature"))?;
        if !Secp256k1Verifier::new().verify_sig(
            signature,
            channel.signer(self.state().side().other()),
            signing_hash(digest),
        ) {
            return Err(DeliverError::Unbound);
        }
        Ok(())
    }

    /// Whether the next frame of this job's answer may leave now.
    fn check_release(
        &self,
        work_id: Digest,
        sent: bool,
        now: SystemTime,
    ) -> Result<(), DeliverError> {
        let state = self.state();
        let job = state.job_by_id(work_id).ok_or_else(|| {
            state
                .terminal_by_id(work_id)
                .map_or(DeliverError::NoSuchJob, |terminal| {
                    DeliverError::Terminated {
                        outcome: terminal.outcome.name(),
                    }
                })
        })?;
        if job
            .result()
            .is_some_and(|(r, _)| r.outcome == WorkResultOutcome::Cancelled)
        {
            return Err(DeliverError::Terminated {
                outcome: "cancelled",
            });
        }
        if state.is_closing() {
            return Err(EndpointError::NotAdmitting.into());
        }
        let fresh = self.admitting(now).map(|_| ());
        if !matches!(fresh, Ok(()) | Err(EndpointError::ObservationStale)) {
            fresh?;
        }
        // A stale read can still tell that a job has expired. The first frame
        // leaves while the whole delivery margin is ahead of it, and the
        // rest may use that margin up.
        let deadlines = state.channel().deadlines(job.authorization())?;
        let deadline = if sent {
            deadlines.terminal
        } else {
            deadlines.dispatch
        }
        .get();
        let height = state.cursor().0;
        if height > deadline {
            return Err(WorkSetupError::DeliveryUnreachable { height, deadline }.into());
        }
        Ok(fresh?)
    }
}
impl WorkService {
    /// Opens the live output of a job whose run has just begun.
    pub(super) fn go_live(
        &self,
        work_id: Digest,
        facts: AdmissionFacts,
        stop: admission::Cancellation,
    ) -> LiveRun {
        let _changed = self.endpoint.announce();
        let (output, progress) = watch::channel(Progress {
            stop,
            facts,
            events: Vec::new(),
            size: TranscriptSize::default(),
        });
        self.live.lock().insert(work_id, progress);
        LiveRun {
            jobs: self.live.clone(),
            work_id,
            output,
        }
    }

    /// Takes the channel once the next frame may leave. While the last read
    /// of the chain is too old to tell, it waits.
    async fn releasable(
        &self,
        work_id: Digest,
        sent: bool,
    ) -> Result<EndpointGuard<'_, PaidEndpoint>, DeliverError> {
        loop {
            let changed = self.endpoint.changed().notified();
            let endpoint = self.endpoint().await?;
            match endpoint.check_release(work_id, sent, self.context.current()) {
                Err(DeliverError::Endpoint(EndpointError::ObservationStale)) => {
                    drop(endpoint);
                    changed.await;
                }
                checked => return checked.map(|()| endpoint),
            }
        }
    }

    /// Lets one frame leave. The first takes delivery credit for the job,
    /// recorded before any output is out. While answers that are not paid yet
    /// hold the credit, it waits.
    async fn release(&self, work_id: Digest, sent: bool) -> Result<(), DeliverError> {
        loop {
            let changed = self.endpoint.changed().notified();
            let mut endpoint = self.releasable(work_id, sent).await?;
            if endpoint
                .state()
                .job_by_id(work_id)
                .is_some_and(|job| job.phase().delivered())
            {
                return Ok(());
            }
            let record = ChannelRecord::PlaintextReleased { work_id };
            match endpoint
                .store
                .commit(record, &Secp256k1Verifier::new())
                .await
            {
                Err(WorkStoreError::Channel(error))
                    if channel_refusal(&error) == WorkRefusal::NotReady =>
                {
                    drop(endpoint);
                    changed.await;
                }
                saved => {
                    saved?;
                    return Ok(());
                }
            }
        }
    }

    /// Where this job's stream reads on, or nothing while there is neither
    /// live output nor a result.
    async fn output(
        &self,
        work_id: Digest,
        sent: bool,
        facts: Option<AdmissionFacts>,
    ) -> Result<Option<(AdmissionFacts, Output)>, DeliverError> {
        let mut endpoint = self.releasable(work_id, sent).await?;
        let state = endpoint.state();
        let job = state.job_by_id(work_id).ok_or(DeliverError::NoSuchJob)?;
        let Some((result, signature)) = job.result().copied() else {
            if state.job_is_indeterminate(work_id) {
                // An earlier process ran this job, and its output is lost.
                return Err(DeliverError::NoSuchJob);
            }
            let live = self.live.lock().get(&work_id).cloned();
            return Ok(live.map(|live| {
                let facts = live.borrow().facts;
                (facts, Output::Running(live))
            }));
        };
        let facts = match facts {
            Some(facts) => facts,
            None => endpoint.job_facts(work_id).await?,
        };
        endpoint
            .store
            .load_retained_transcript(work_id, facts.max_spool_bytes, false)
            .await?;
        let transcript = endpoint
            .state()
            .job_by_id(work_id)
            .ok_or(DeliverError::NoSuchJob)?
            .transcript
            .clone();
        let delivery = Delivery {
            result,
            signature,
            transcript,
        };
        Ok(Some((facts, Output::Finished(Box::new(delivery)))))
    }

    pub(super) fn result_stream(
        &self,
        request: StreamResultRequest,
        context: TransportContext,
    ) -> PaidResultStream {
        let service = self.clone();
        PaidResultStream::new(async_stream::stream! {
            let Some(exporter) = context.open_exporter else {
                yield Err(WireStatus::new(hellas_wire::WireCode::PermissionDenied, "delivery requires a bound connection")); return;
            };
            let Some(work_id) = work_id_bytes(&request.work_id) else {
                yield Err(WireStatus::new(hellas_wire::WireCode::InvalidArgument, "invalid work id")); return;
            };
            let authenticated = match service.endpoint().await {
                Ok(endpoint) => endpoint.authenticate(
                    request.route.as_ref(),
                    &request.client_signature,
                    delivery_request_digest(endpoint.state().channel(), work_id, &exporter),
                ),
                Err(error) => Err(error.into()),
            };
            if let Err(error) = authenticated {
                yield Ok(stream_refusal(error)); return;
            }
            let (mut position, mut known) = (0, None);
            loop {
                let changed = service.endpoint.changed().notified();
                let output = service.output(work_id, position != 0, known).await;
                let (facts, mut live) = match output {
                    Ok(None) => { changed.await; continue; }
                    Err(error) => { yield Ok(stream_refusal(error)); return; }
                    Ok(Some((facts, Output::Running(live)))) => (facts, live),
                    Ok(Some((facts, Output::Finished(delivery)))) => {
                        let Delivery { result, signature, transcript } = *delivery;
                        let events = match decode_transcript(&transcript, facts.max_spool_bytes as usize) {
                            Ok(events) => events,
                            Err(error) => { yield Err(WireStatus::new(hellas_wire::WireCode::Internal, error.to_string())); return; }
                        };
                        // A slow reader must not hold this job's memory.
                        drop(transcript);
                        let Some(tail) = events.get(position..) else {
                            yield Err(WireStatus::new(hellas_wire::WireCode::Internal, "result shorter than streamed prefix")); return;
                        };
                        for (index, frame) in result_frames(&result, &signature, tail, facts.max_encoded_result_frame).enumerate() {
                            let frame = match frame {
                                Ok(frame) if frame.encoded_len() <= facts.max_encoded_result_frame as usize => frame,
                                _ => { yield Err(WireStatus::new(hellas_wire::WireCode::Internal, "result frame exceeds bound")); return; }
                            };
                            if let Err(error) = service.release(work_id, position != 0 || index != 0).await { yield Ok(stream_refusal(error)); return; }
                            yield Ok(frame);
                        }
                        // A released failure is never paid for; end it now
                        // rather than hold its price until the payment deadline.
                        if result.outcome == WorkResultOutcome::Failed
                            && let Err(error) = service.end_failed_delivery(work_id).await
                        {
                            tracing::warn!(target: TARGET, %error, "a released failed result stays open until its deadline");
                        }
                        return;
                    }
                };
                known = Some(facts);
                let pending = live.borrow_and_update().events[position..].to_vec();
                for batch in prefix_batches(&pending, facts.max_encoded_result_frame) {
                    let frame = match encode_transcript(batch) {
                        Ok(prefix) => WorkStreamEvent { outcome: Some(work_stream_event::Outcome::Prefix(prefix)) },
                        Err(error) => { yield Err(WireStatus::new(hellas_wire::WireCode::Internal, error.to_string())); return; }
                    };
                    if frame.encoded_len() > facts.max_encoded_result_frame as usize {
                        yield Err(WireStatus::new(hellas_wire::WireCode::Internal, "prefix exceeds frame bound")); return;
                    }
                    if let Err(error) = service.release(work_id, position != 0).await { yield Ok(stream_refusal(error)); return; }
                    position += batch.len(); yield Ok(frame);
                }
                tokio::select! {
                    () = changed => {}
                    _ = live.changed() => {}
                }
            }
        })
    }
}
/// Collects one result. A provider whose answer breaks the rules is not paid
/// for the job. An error from `progress` says that it cannot read the answer,
/// which counts as that. A lost connection or a refusal leaves the job open.
pub async fn fetch_result_stream<T>(
    transport: T,
    endpoint: &mut impl ClientChannel,
    ready: &ReadyChannel,
    work_id: Digest,
    mut progress: impl FnMut(&OutputEventEnvelope) -> Result<(), PaidWorkError>,
) -> Result<Delivery, DeliverError>
where
    T: StreamTransport + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
    T::Stream: 'static,
{
    let exporter = transport
        .context()
        .open_exporter
        .ok_or(DeliverError::Unbindable)?;
    let (request, prepared, facts, worker) = {
        let mut endpoint = endpoint.client().await?;
        endpoint.load_retained_input(work_id).await?;
        let job = endpoint
            .state()
            .job_by_id(work_id)
            .ok_or(DeliverError::NoSuchJob)?;
        let prepared = PreparedInvocation::from_canonical_bytes(
            job.prepared_input(),
            crate::content::MAX_CONTENT_BYTES,
        )
        .map_err(PaidWorkError::from)?;
        let (_, facts) = endpoint.state().accepted_facts(job, &prepared)?;
        (
            endpoint.request_delivery(work_id, &exporter)?,
            prepared,
            facts,
            job.authorization().worker,
        )
    };
    let mut verifier = output::StreamVerifier::new(
        prepared.request.clone(),
        hellas_auth::PublicKey::Secp256k1(ready.channel().signer(worker).to_bytes()),
        facts.max_transcript_payload_bytes as usize,
    )
    .map_err(PaidWorkError::from)?;
    let mut events = Vec::new();
    let mut size = TranscriptSize::default();
    let mut stream = WorkClientImpl::new(transport)
        .stream_result(request)
        .await?;
    let received = async {
        while let Some(frame) = stream.next().await {
            let frame = frame?;
            if frame.encoded_len() > facts.max_encoded_result_frame as usize {
                return Err(DeliverError::OverFrame {
                    actual: frame.encoded_len() as u64,
                    limit: facts.max_encoded_result_frame as u64,
                });
            }
            let (bytes, terminal) = match frame.outcome {
                Some(work_stream_event::Outcome::Prefix(bytes)) => (bytes, None),
                Some(work_stream_event::Outcome::Terminal(terminal)) => {
                    let signed = endpoint
                        .client()
                        .await?
                        .signed_reply(
                            work_id,
                            <WorkResult as PrivateRecord>::decode(&terminal.result)?,
                            &terminal.provider_signature,
                        )
                        .await?;
                    if signed.0.outcome == WorkResultOutcome::Cancelled {
                        return Err(DeliverError::Malformed("unsolicited cancellation"));
                    }
                    (terminal.terminal_transcript, Some(signed))
                }
                Some(work_stream_event::Outcome::Refused(refused)) => {
                    return Err(DeliverError::Refused {
                        refusal: WorkRefusal::from_code(refused.code)
                            .ok_or(DeliverError::Malformed("refusal code"))?,
                        reason: refused.reason,
                    });
                }
                _ => return Err(DeliverError::Malformed("invalid streaming result frame")),
            };
            let batch = decode_transcript(&bytes, facts.max_spool_bytes as usize)?;
            if batch.is_empty() || (terminal.is_some() && batch.len() != 1) {
                return Err(DeliverError::Malformed("invalid stream terminal"));
            }
            for event in batch {
                verifier.push(event.clone()).map_err(PaidWorkError::from)?;
                if terminal.is_none() && verifier.terminal_seen() {
                    return Err(DeliverError::Malformed("terminal in prefix frame"));
                }
                size = size.appended(&event)?;
                if size.events > facts.max_output_events
                    || size.encoded_len()? as u64 > facts.max_spool_bytes
                {
                    return Err(DeliverError::Malformed(
                        "live result exceeds authorized output",
                    ));
                }
                if terminal.is_none() {
                    progress(&event)?;
                }
                events.push(event);
            }
            if let Some((result, signature)) = terminal {
                if stream.next().await.transpose()?.is_some() {
                    return Err(DeliverError::Malformed("event after terminal result"));
                }
                stream.finish()?;
                verifier.finish().map_err(PaidWorkError::from)?;
                prepared
                    .verify_admitted_output(
                        ready.invocation_policy(),
                        facts,
                        &hellas_auth::PublicKey::Secp256k1(
                            ready.channel().signer(worker).to_bytes(),
                        ),
                        &events,
                    )
                    .map_err(PaidWorkError::from)?;
                let delivered = Delivery {
                    result,
                    signature,
                    transcript: encode_transcript(&events)?.into(),
                };
                return endpoint
                    .client()
                    .await?
                    .receive_stream(work_id, ready, delivered, &prepared)
                    .await;
            }
        }
        stream.finish()?;
        Err(DeliverError::Malformed(
            "result stream ended without terminal result",
        ))
    }
    .await;
    if let Err(
        DeliverError::Malformed(_)
        | DeliverError::OverFrame { .. }
        | DeliverError::Record(_)
        | DeliverError::Store(WorkStoreError::Channel(_)),
    ) = &received
    {
        let mut buyer = endpoint.client().await?;
        let job = buyer.state().job_by_id(work_id);
        // A saved answer stands.
        if job.is_some_and(|job| job.result().is_none()) {
            buyer.fail(work_id).await?;
        }
    }
    received
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_private::StoreLocation;

    #[test]
    fn incremental_spool_size_matches_wire_encoding_at_array_boundaries() {
        use crate::test_support::channel as fixture;
        let sample = fixture::transcript_for(&fixture::invocation_request(1), &[0, 255, u32::MAX]);
        let mut events = Vec::new();
        let mut size = TranscriptSize::default();
        for count in 0..=256 {
            if [0, 1, 23, 24, 255, 256].contains(&count) {
                assert_eq!(
                    size.encoded_len().unwrap(),
                    encode_transcript(&events).unwrap().len()
                );
            }
            let event = sample[count % sample.len()].clone();
            size = size.appended(&event).unwrap();
            events.push(event);
        }
    }

    #[tokio::test]
    async fn cancelled_paid_acceptance_finishes_its_commit_and_ram_transfer_before_upload_cleanup()
    {
        use crate::test_support::channel as fixture;
        let root = tempfile::tempdir().unwrap();
        let client_root = tempfile::tempdir().unwrap();
        let ready = fixture::ready_of(
            &fixture::descriptor_with(fixture::fetch_policy()),
            fixture::CURSOR,
        );
        let store =
            fixture::store_at(root.path(), &ready, hellas_kernel::Side::B, fixture::CURSOR).await;
        let node = store.content_store();
        let service = WorkService::new(
            crate::test_support::context(),
            fixture::endpoint(ready.clone(), store, fixture::provider()).unwrap(),
        );
        let mut client = fixture::endpoint(
            ready.clone(),
            fixture::store_at(
                client_root.path(),
                &ready,
                hellas_kernel::Side::A,
                fixture::CURSOR,
            )
            .await,
            fixture::client(),
        )
        .unwrap();
        let input = fixture::fetch_bundle(1);
        let request = client
            .propose(
                &JobProposal {
                    prepared_input: input.clone(),
                },
                &fixture::program_content().await,
            )
            .await
            .unwrap();
        let (wire, frames) =
            fixture::input_uploads(ready.channel(), &request, &input.canonical_bytes().unwrap());
        let connection = admission::Cancellation::new();
        crate::test_support::drive_upload(
            service
                .upload_stream(
                    Box::pin(futures::stream::iter(frames.into_iter().map(Ok))),
                    TransportContext {
                        open_exporter: Some([7; 32]),
                        ..Default::default()
                    },
                    connection.clone(),
                )
                .await,
        )
        .await
        .unwrap();
        let refusal = service
            .accept(
                &wire,
                Some(Box::new(|_, _, _| {
                    Err(admission::AdmissionError::Capacity.into())
                })),
            )
            .await
            .unwrap();
        assert!(matches!(
            refusal.outcome,
            Some(hellas_rpc::pb::work::accept_work_response::Outcome::Refused(_))
        ));
        assert!(
            service
                .with_state(|state| state.jobs().next().is_none())
                .await
                .unwrap()
        );
        let capacity = Arc::new(tokio::sync::Semaphore::new(1));
        let reserved = capacity.clone();
        let (started, executed) = tokio::sync::oneshot::channel();
        let execution: super::AcceptExecution = Box::new(move |input, caller, _ready| {
            assert_eq!(
                caller,
                hellas_auth::PublicKey::Secp256k1(fixture::client().party_key().to_bytes())
            );
            let key = admission::BackendKey::of(input)?;
            let permit =
                admission::WorkPermit::new(key.domain(), reserved.try_acquire_owned().unwrap());
            Ok(Box::new(move |work| {
                started.send((work, permit)).unwrap();
            }))
        });
        let (entered, release) = service
            .endpoint()
            .await
            .unwrap()
            .store
            .pause_next_commit_for_test()
            .await;
        let (accepting, proposal) = (service.clone(), wire.clone());
        let caller =
            tokio::spawn(
                async move { accepting.accept(&proposal, Some(execution)).await.unwrap() },
            );
        entered.await.unwrap();
        assert_eq!(
            capacity.available_permits(),
            0,
            "reserved before the first store frame"
        );
        caller.abort();
        let _ = caller.await;
        connection.cancel();
        assert!(
            node.ram_pool().held() > 0,
            "the owned transition retains staged bytes while the real SQLite worker waits"
        );
        release.send(()).unwrap();
        let response = service.accept(&wire, None).await.unwrap();
        let work = client.accepted(&response).await.unwrap();
        let (executed, permit) = executed.await.unwrap();
        assert_eq!(
            executed, work,
            "the accepted owner survives the dropped RPC"
        );
        drop(permit);
        assert_eq!(capacity.available_permits(), 1);

        assert_eq!(
            node.ram_pool().held(),
            0,
            "accepted input moves out of staging accounting"
        );
        assert!(matches!(
            service.begin_run(work, &ready).await.unwrap(),
            RunAdmission::Invoke(_)
        ));
        service.end_run(work).await.unwrap();
        for path in crate::test_support::all_files(root.path()) {
            let bytes = std::fs::read(path).unwrap();
            let body = input.canonical_bytes().unwrap();
            assert!(!bytes.windows(body.len()).any(|window| window == body));
        }
    }

    #[tokio::test]
    async fn retained_restart_delivers_and_verifies_when_input_plus_transcript_exceeds_ram() {
        use crate::test_support::channel as fixture;
        use hellas_rpc::protocol::invocation::{Artifact, InvocationInput, compute, output};
        use hellas_store::content::{DiskStore, IndexMode, Reservations};

        async fn reopen(
            root: &std::path::Path,
            ready: &ReadyChannel,
            role: hellas_kernel::Side,
            bytes: u64,
        ) -> ChannelStore {
            let location = StoreLocation::for_test(root);
            let content = DiskStore::open(
                location.child("content"),
                vec![],
                IndexMode::Resume,
                None,
                Reservations::ram(bytes),
                false,
            )
            .await
            .unwrap();
            let store = fixture::open_channel(
                &location,
                ready.channel().clone(),
                role,
                fixture::origin(),
                content.clone(),
            )
            .await
            .unwrap();
            content.finish_recovery().await.unwrap();
            store
        }

        let provider_root = tempfile::tempdir().unwrap();
        let client_root = tempfile::tempdir().unwrap();
        let policy = fixture::work_policy();
        let ready = fixture::ready_of(&fixture::descriptor_with(policy.clone()), fixture::CURSOR);
        let mut plan = fixture::plan();
        plan.calls[0].args.push(compute::Arg::Input {
            object: "prompt".into(),
        });
        plan.outputs[0].kind = compute::OutputKind::Buffer {
            max_bytes: 768 << 10,
        };
        let invocation = InvocationInput {
            artifacts: vec![Artifact::new(
                "prompt",
                "catena.bytes.v1",
                vec![3; 768 << 10],
            )],
            parameters: hellas_rpc::JsonBytes(plan.canonical_bytes().unwrap()),
        };
        let mut request = fixture::invocation_request(1);
        request.input = invocation.content_id().unwrap();
        let input = PreparedInvocation::new(
            request,
            &fixture::manifest(),
            invocation,
            policy.canonical_bytes().unwrap(),
        )
        .unwrap();
        let input_len = input.canonical_bytes().unwrap().len() as u64;
        let mut client = fixture::endpoint(
            ready.clone(),
            fixture::store_at(
                client_root.path(),
                &ready,
                hellas_kernel::Side::A,
                fixture::CURSOR,
            )
            .await,
            fixture::client(),
        )
        .unwrap();
        let mut provider = fixture::endpoint(
            ready.clone(),
            fixture::store_at(
                provider_root.path(),
                &ready,
                hellas_kernel::Side::B,
                fixture::CURSOR,
            )
            .await,
            fixture::provider(),
        )
        .unwrap();
        let request = client
            .propose(
                &JobProposal {
                    prepared_input: input.clone(),
                },
                &fixture::program_content().await,
            )
            .await
            .unwrap();
        let authorization = WorkAuthorization::decode_exact(&request.authorization).unwrap();
        fixture::seed_content(
            &mut provider.store,
            authorization,
            input.canonical_bytes().unwrap().into(),
        )
        .await;
        let service = WorkService::new(crate::test_support::context(), provider);
        let reply = service.accept(&request, None).await.unwrap();
        let work = client.accepted(&reply).await.unwrap();
        let mut provider = service.endpoint().await.unwrap();
        let now = crate::test_support::current();
        provider.begin_run(work, &ready, now).await.unwrap();
        let transcript = output::InvocationOutput {
            outcome: output::Outcome::Succeeded,
            artifacts: vec![Artifact::new(
                "answer",
                "catena.bytes.v1",
                vec![7; 768 << 10],
            )],
            metadata: hellas_rpc::JsonBytes(
                hellas_rpc::value::canonical_dag_cbor(&compute::RunMetadata {
                    steps: 0,
                    stop: None,
                })
                .unwrap(),
            ),
        }
        .sign(&input.request, &fixture::provider_producer(), 16 << 10)
        .unwrap();
        let transcript_len = encode_transcript(&transcript).unwrap().len() as u64;
        // Cut short while it saves, the result can be read on the same endpoint,
        // and no step is taken before the endpoint knows of it.
        let (entered, release) = provider.store.pause_next_commit_for_test().await;
        tokio::select! {
            result = provider.record_result(work, &transcript) => {
                panic!("the write was not paused: {:?}", result.err())
            }
            paused = entered => paused.unwrap(),
        }
        drop(release);
        assert!(matches!(
            provider.end_run(work).await,
            Err(crate::work::RunError::Store(
                crate::work_store::WorkStoreError::Stale
            ))
        ));
        provider.settle().await.unwrap();
        provider
            .load_retained_transcript(work, &input)
            .await
            .unwrap();
        let read = &provider.state().job_by_id(work).unwrap().transcript;
        assert_eq!(read.len() as u64, transcript_len);
        let pool_bytes = input_len + transcript_len - 1;
        assert!(input_len < pool_bytes && transcript_len < pool_bytes);
        let provider_node = provider.store.content_store();
        let client_node = client.store.content_store();
        drop(provider);
        drop(service);
        drop(client);
        provider_node.close().await;
        client_node.close().await;
        drop(provider_node);
        drop(client_node);

        let provider = reopen(
            provider_root.path(),
            &ready,
            hellas_kernel::Side::B,
            pool_bytes,
        )
        .await;
        let node = provider.content_store();
        let service = WorkService::new(
            crate::test_support::context(),
            fixture::endpoint(ready.clone(), provider, fixture::provider()).unwrap(),
        );
        let client_store = reopen(
            client_root.path(),
            &ready,
            hellas_kernel::Side::A,
            pool_bytes,
        )
        .await;
        let client_node = client_store.content_store();
        let mut client = fixture::endpoint(ready.clone(), client_store, fixture::client()).unwrap();
        let (transport, server) = crate::test_support::transport::transport_pair();
        let serving = fixture::serve_work(server, service.clone());
        let delivery =
            fetch_result_stream(transport.clone(), &mut client, &ready, work, |_| Ok(()))
                .await
                .unwrap();
        assert_eq!(delivery.transcript.len() as u64, transcript_len);
        assert_eq!(node.ram_pool().held(), transcript_len);
        drop(delivery);
        drop(client);
        client_node.close().await;
        drop(client_node);

        // Ready recovery validates against the caller's original input while
        // a charged transcript snapshot outlives the endpoint's cache changes.
        let client_store = reopen(
            client_root.path(),
            &ready,
            hellas_kernel::Side::A,
            pool_bytes,
        )
        .await;
        let client_node = client_store.content_store();
        let mut client = fixture::endpoint(ready.clone(), client_store, fixture::client()).unwrap();
        client.load_retained_transcript(work, &input).await.unwrap();
        let retained = client.state().job_by_id(work).unwrap().transcript.clone();
        assert_eq!(client_node.ram_pool().held(), transcript_len);
        let roots = client.state().retained_roots().clone();
        let mut wrong = input.clone();
        wrong.request.nonce = [2; 32];
        assert!(client.verified(work, &wrong).await.is_err());
        assert_eq!(client.state().retained_roots(), &roots);
        assert_eq!(
            client.state().job_by_id(work).unwrap().phase(),
            JobPhase::Ready
        );
        client.verified(work, &input).await.unwrap();
        assert_eq!(client_node.ram_pool().held(), transcript_len);
        assert_eq!(
            crate::model::work::work_content(ContentRef::for_bytes(&retained)),
            client
                .state()
                .job_by_id(work)
                .unwrap()
                .result()
                .unwrap()
                .0
                .transcript_content
        );
        let now = crate::test_support::current();
        let payment = client.pay(work, now).await.unwrap();
        let credited = service.credit(&payment).await;
        assert_eq!(
            client.acknowledged(work, &credited).unwrap(),
            fixture::PRICE
        );
        serving.abort();
    }

    #[tokio::test]
    async fn retained_hydration_preserves_ephemeral_bodies_until_their_terminal() {
        use crate::test_support::channel as fixture;
        use base64::Engine as _;
        use hellas_fetch::http::HttpResponseEvent;
        use hellas_rpc::output::{AdaptorEvent, OutputEvent};
        let provider_root = tempfile::tempdir().unwrap();
        let client_root = tempfile::tempdir().unwrap();
        let mut policy = fixture::work_policy();
        policy.admissions.extend(fixture::fetch_policy().admissions);
        let ready = fixture::ready_of(&fixture::descriptor_with(policy.clone()), fixture::CURSOR);
        let provider = fixture::endpoint(
            ready.clone(),
            fixture::store_at(
                provider_root.path(),
                &ready,
                hellas_kernel::Side::B,
                fixture::CURSOR,
            )
            .await,
            fixture::provider(),
        )
        .unwrap();
        let mut client = fixture::endpoint(
            ready.clone(),
            fixture::store_at(
                client_root.path(),
                &ready,
                hellas_kernel::Side::A,
                fixture::CURSOR,
            )
            .await,
            fixture::client(),
        )
        .unwrap();
        let mut retained = fixture::bundle(1);
        retained.application_policy = hellas_rpc::JsonBytes(policy.canonical_bytes().unwrap());
        let mut ephemeral = fixture::fetch_bundle(2);
        ephemeral.application_policy = retained.application_policy.clone();
        let content = fixture::program_content().await;
        let service = WorkService::new(crate::test_support::context(), provider);
        let mut ids = Vec::new();
        for input in [&retained, &ephemeral] {
            let proposal = client
                .propose(
                    &JobProposal {
                        prepared_input: input.clone(),
                    },
                    &content,
                )
                .await
                .unwrap();
            let authorization = WorkAuthorization::decode_exact(&proposal.authorization).unwrap();
            fixture::seed_content(
                &mut service.endpoint().await.unwrap().store,
                authorization,
                input.canonical_bytes().unwrap().into(),
            )
            .await;
            let reply = service.accept(&proposal, None).await.unwrap();
            ids.push(client.accepted(&reply).await.unwrap());
        }
        let mut provider = service.endpoint().await.unwrap();
        let now = crate::test_support::current();
        provider.begin_run(ids[0], &ready, now).await.unwrap();
        provider
            .record_result(
                ids[0],
                &fixture::transcript_for(&retained.request, &[9, 10]),
            )
            .await
            .unwrap();
        let facts = provider.job_facts(ids[0]).await.unwrap();
        provider
            .store
            .load_retained_transcript(ids[0], facts.max_spool_bytes, false)
            .await
            .unwrap();
        assert_eq!(
            provider.state().job_by_id(ids[1]).unwrap().prepared_input(),
            ephemeral.canonical_bytes().unwrap()
        );
        provider.begin_run(ids[1], &ready, now).await.unwrap();
        let payloads = [
            OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status: 200,
                headers: vec![],
            })),
            OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Body {
                base64: base64::engine::general_purpose::STANDARD.encode([11, 12]),
            })),
        ]
        .iter()
        .map(|event| hellas_rpc::fetch::encode_fetch_event_payload(event).unwrap())
        .collect::<Vec<_>>();
        let terminal =
            hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length)
                .unwrap();
        let output = hellas_rpc::protocol::invocation::fetch::output(&payloads, &terminal)
            .unwrap()
            .sign(&ephemeral.request, &fixture::provider_producer(), 1024)
            .unwrap();
        provider.record_result(ids[1], &output).await.unwrap();
        drop(provider);
        let (transport, server) = crate::test_support::transport::transport_pair();
        let serving = fixture::serve_work(server, service);
        fetch_result_stream(transport, &mut client, &ready, ids[1], |_| Ok(()))
            .await
            .unwrap();
        assert_eq!(
            client.state().job_by_id(ids[1]).unwrap().prepared_input(),
            ephemeral.canonical_bytes().unwrap()
        );
        client.verified(ids[1], &ephemeral).await.unwrap();
        assert!(
            !client
                .state()
                .job_by_id(ids[1])
                .unwrap()
                .prepared_input()
                .is_empty()
        );
        serving.abort();
    }

    #[tokio::test]
    async fn owned_collected_body_stays_verified_and_charged_when_another_job_evicts_its_cache() {
        use crate::test_support::channel as fixture;
        let root = tempfile::tempdir().unwrap();
        let client_root = tempfile::tempdir().unwrap();
        let ready = fixture::ready();
        let provider = fixture::endpoint(
            ready.clone(),
            fixture::store_at(root.path(), &ready, hellas_kernel::Side::B, fixture::CURSOR).await,
            fixture::provider(),
        )
        .unwrap();
        let mut client = fixture::endpoint(
            ready.clone(),
            fixture::store_at(
                client_root.path(),
                &ready,
                hellas_kernel::Side::A,
                fixture::CURSOR,
            )
            .await,
            fixture::client(),
        )
        .unwrap();
        let content = fixture::program_content().await;
        let service = WorkService::new(crate::test_support::context(), provider);
        let mut jobs = Vec::new();
        for nonce in 1..=2 {
            let input = fixture::bundle(nonce);
            let proposal = client
                .propose(
                    &JobProposal {
                        prepared_input: input.clone(),
                    },
                    &content,
                )
                .await
                .unwrap();
            fixture::seed_content(
                &mut service.endpoint().await.unwrap().store,
                WorkAuthorization::decode_exact(&proposal.authorization).unwrap(),
                input.canonical_bytes().unwrap().into(),
            )
            .await;
            let response = service.accept(&proposal, None).await.unwrap();
            let work = client.accepted(&response).await.unwrap();
            let mut provider = service.endpoint().await.unwrap();
            let now = crate::test_support::current();
            provider.begin_run(work, &ready, now).await.unwrap();
            let events = fixture::transcript_for(&input.request, &[9, 10]);
            provider.record_result(work, &events).await.unwrap();
            jobs.push(work);
        }
        let mut provider = service.endpoint().await.unwrap();
        provider.store.load_retained_content(jobs[0]).await.unwrap();
        let job = provider.state().job_by_id(jobs[0]).unwrap();
        let expected = job.result().unwrap().0.transcript_content;
        let snapshot = job.transcript.clone();
        provider.store.load_retained_content(jobs[1]).await.unwrap();
        assert!(
            provider
                .state()
                .job_by_id(jobs[0])
                .unwrap()
                .transcript()
                .is_empty()
        );
        assert_eq!(
            crate::model::work::work_content(ContentRef::for_bytes(&snapshot)),
            expected
        );
        let current = provider.state().job_by_id(jobs[1]).unwrap();
        let pool = provider.store.content_store().ram_pool();
        assert_eq!(
            pool.held(),
            snapshot.len() as u64
                + current.prepared_input().len() as u64
                + current.transcript().len() as u64
        );
        let events = decode_transcript(&snapshot, fixture::WIDE_FRAME as usize).unwrap();
        let reconstructed = crate::job::paid_terminal_result(
            ready.channel(),
            provider.state().job_by_id(jobs[0]).unwrap().authorization(),
            ready.invocation_policy(),
            &fixture::bundle(1),
            &events,
        )
        .unwrap();
        assert_eq!(reconstructed.transcript_content, expected);
        let held = pool.held();
        let bytes = snapshot.len() as u64;
        drop(snapshot);
        assert_eq!(pool.held(), held - bytes);
    }

    /// Whoever takes the channel after a cancelled write sees what it wrote.
    #[tokio::test]
    async fn a_cancelled_observation_still_moves_the_cursor() {
        use crate::test_support::channel as fixture;
        let root = tempfile::tempdir().unwrap();
        let ready = fixture::ready();
        let store =
            fixture::store_at(root.path(), &ready, hellas_kernel::Side::B, fixture::CURSOR).await;
        let provider = fixture::endpoint(ready, store, fixture::provider()).unwrap();
        let service = WorkService::new(crate::test_support::context(), provider);
        let (entered, release) = service
            .endpoint()
            .await
            .unwrap()
            .store
            .pause_next_commit_for_test()
            .await;
        let payment = fixture::payment_object();
        let observed = fixture::observed_at(fixture::CURSOR + 1, &payment, None);
        let mut driver = service.drive().unwrap();
        tokio::select! {
            result = driver.observe(&observed) => panic!("the write was not paused: {result:?}"),
            paused = entered => paused.unwrap(),
        }
        drop(release);
        let cursor = service.with_state(|state| state.cursor().0).await.unwrap();
        assert_eq!(cursor, fixture::CURSOR + 1);
    }

    #[derive(Clone, Copy)]
    enum PauseAt {
        Loop,
        LiveBatch,
        Retained,
    }

    #[derive(Clone, Copy)]
    enum AfterPause {
        Resume,
        Expire,
        Close,
        Poison,
    }

    async fn paused_stream(pause_at: PauseAt, after: AfterPause) {
        use crate::test_support::channel as fixture;
        use base64::Engine as _;
        use hellas_fetch::http::HttpResponseEvent;
        use hellas_rpc::output::{AdaptorEvent, OutputEvent};
        use hellas_rpc::protocol::invocation::{Admission, fetch};
        use std::time::Duration;

        let provider_root = tempfile::tempdir().unwrap();
        let client_root = tempfile::tempdir().unwrap();
        let mut policy = fixture::fetch_policy();
        let Admission::Fetch { admission } = &mut policy.admissions[0] else {
            unreachable!();
        };
        admission.limits.max_encoded_result_frame = 8192;
        let descriptor = fixture::descriptor_with(policy.clone());
        let mut input = fixture::fetch_bundle(1);
        input.application_policy = hellas_rpc::JsonBytes(policy.canonical_bytes().unwrap());
        let provider_store = fixture::store_for_channel(
            provider_root.path(),
            descriptor.channel(),
            hellas_kernel::Side::B,
            fixture::CURSOR,
        )
        .await;
        let client_store = fixture::store_for_channel(
            client_root.path(),
            descriptor.channel(),
            hellas_kernel::Side::A,
            fixture::CURSOR,
        )
        .await;
        let ready = fixture::ready_of(&descriptor, fixture::CURSOR);
        let provider =
            fixture::endpoint(ready.clone(), provider_store, fixture::provider()).unwrap();
        let mut client = fixture::client_service(
            fixture::endpoint(ready.clone(), client_store, fixture::client()).unwrap(),
            ready.clone(),
        )
        .await;
        let proposal = client
            .propose(
                &JobProposal {
                    prepared_input: input.clone(),
                },
                &fixture::program_content().await,
            )
            .await
            .unwrap();
        let service = WorkService::new(crate::test_support::context(), provider);
        let response = fixture::accept_uploaded_client(&service, &client, &proposal).await;
        let work = client
            .client()
            .await
            .unwrap()
            .accepted(&response)
            .await
            .unwrap();
        let RunAdmission::Invoke(admitted) = service.begin_run(work, &ready).await.unwrap() else {
            panic!("the first run of an accepted job must invoke");
        };
        let facts = admitted.facts().unwrap();
        service.observe_ready(ready.clone()).await.unwrap();
        let payloads = [
            OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status: 200,
                headers: vec![],
            })),
            OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Body {
                base64: base64::engine::general_purpose::STANDARD.encode(vec![7; 96]),
            })),
        ]
        .iter()
        .map(|event| hellas_rpc::fetch::encode_fetch_event_payload(event).unwrap())
        .collect::<Vec<_>>();
        let terminal =
            hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length)
                .unwrap();
        let transcript = fetch::output(&payloads, &terminal)
            .unwrap()
            .sign(&input.request, &fixture::provider_producer(), 8)
            .unwrap();
        let prefixes = &transcript[..transcript.len() - 1];
        assert!(prefix_batches(prefixes, facts.max_encoded_result_frame).count() > 1);
        let _live = match pause_at {
            PauseAt::Retained => {
                service.record_result(work, &transcript).await.unwrap();
                None
            }
            PauseAt::Loop | PauseAt::LiveBatch => {
                let live =
                    service.go_live(work, facts, admitted.admission().cancellation().clone());
                let initial = if matches!(pause_at, PauseAt::Loop) {
                    &prefixes[..1]
                } else {
                    prefixes
                };
                for event in initial {
                    live.publish(event.clone()).unwrap();
                }
                Some(live)
            }
        };
        let mut stream = service.result_stream(
            client
                .client()
                .await
                .unwrap()
                .request_delivery(work, &[7; 32])
                .unwrap(),
            TransportContext {
                open_exporter: Some([7; 32]),
                ..Default::default()
            },
        );
        let first = stream.next().await.unwrap().unwrap();
        assert!(matches!(
            first.outcome,
            Some(work_stream_event::Outcome::Prefix(_))
        ));
        service.suspend().await.unwrap();
        if !matches!(pause_at, PauseAt::Retained) {
            // Completion may be persisted while stale, but it must not be released.
            service.record_result(work, &transcript).await.unwrap();
        }
        let mut frames = vec![first];
        let next = stream.next();
        tokio::pin!(next);
        tokio::select! {
            frame = &mut next => {
                panic!("stale observation must expose neither plaintext nor a terminal refusal: {frame:?}")
            }
            () = crate::test_support::context().sleep(Duration::from_millis(100)) => {}
        }
        assert!(
            service.observe_ready(ready.clone()).await.is_err(),
            "rereading the old certified height must not restore freshness"
        );
        tokio::select! {
            frame = &mut next => {
                panic!("rereading the old certified height must not restore freshness: {frame:?}")
            }
            () = crate::test_support::context().sleep(Duration::from_millis(100)) => {}
        }
        if matches!(after, AfterPause::Poison) {
            let endpoint = service.endpoint.clone();
            let panicked = tokio::spawn(async move {
                let _held = endpoint.lock().await;
                panic!("a panic under the endpoint lock");
            });
            assert!(panicked.await.is_err());
            // Without a wake from the poisoning, the parked stream never returns.
            match (&mut next).await.unwrap() {
                Ok(WorkStreamEvent {
                    outcome: Some(work_stream_event::Outcome::Refused(refusal)),
                }) => assert_eq!(refusal.code, WorkRefusalCode::Unavailable as i32),
                other => panic!("a poisoned endpoint must end the stream: {other:?}"),
            }
            assert!(stream.next().await.is_none());
            return;
        }

        let height = if matches!(after, AfterPause::Expire) {
            fixture::deadlines().terminal.get() + 1
        } else {
            fixture::CURSOR + 1
        };
        let pending = matches!(after, AfterPause::Close)
            .then(|| fixture::contest_at(ready.channel().edge(), height));
        fixture::observe_service(&service, height, pending.as_ref()).await;
        if matches!(after, AfterPause::Resume) {
            service
                .observe_ready(fixture::ready_of(&descriptor, height))
                .await
                .unwrap();
        }
        let resumed = (&mut next).await.unwrap();
        if !matches!(after, AfterPause::Resume) {
            match resumed {
                Ok(WorkStreamEvent {
                    outcome: Some(work_stream_event::Outcome::Refused(refusal)),
                }) => {
                    assert_eq!(
                        refusal.code,
                        if matches!(after, AfterPause::Expire) {
                            WorkRefusalCode::Expired as i32
                        } else if service
                            .with_state(|state| state.job_by_id(work).is_some())
                            .await
                            .unwrap()
                        {
                            // The worker retains a released job so a signed payment
                            // in flight can still be collected during the contest.
                            WorkRefusalCode::Unavailable as i32
                        } else {
                            WorkRefusalCode::Declined as i32
                        }
                    );
                }
                other => panic!("ended stream released output: {other:?}"),
            }
            assert!(stream.next().await.is_none());
            assert_eq!(
                service
                    .with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative())
                    .await
                    .unwrap(),
                0
            );
            return;
        }
        frames.push(resumed.unwrap());
        while let Some(frame) = stream.next().await {
            frames.push(frame.unwrap());
        }
        let mut received = Vec::new();
        let mut completed = None;
        for frame in frames {
            let bytes = match frame.outcome.unwrap() {
                work_stream_event::Outcome::Prefix(bytes) => {
                    assert!(completed.is_none(), "prefix after terminal");
                    bytes
                }
                work_stream_event::Outcome::Terminal(end) => {
                    assert!(completed.is_none(), "duplicate terminal");
                    let bytes = end.terminal_transcript.clone();
                    completed = Some(end);
                    bytes
                }
                other => panic!("unexpected resumed frame: {other:?}"),
            };
            received.extend(decode_transcript(&bytes, facts.max_spool_bytes as usize).unwrap());
        }
        assert_eq!(received, transcript, "no skipped or replayed envelopes");
        let completed = completed.expect("exactly one terminal");
        let mut buyer = client.client().await.unwrap();
        let (result, signature) = buyer
            .signed_reply(
                work,
                <WorkResult as PrivateRecord>::decode(&completed.result).unwrap(),
                &completed.provider_signature,
            )
            .await
            .unwrap();
        buyer
            .receive_stream(
                work,
                &ready,
                Delivery {
                    result,
                    signature,
                    transcript: encode_transcript(&received).unwrap().into(),
                },
                &input,
            )
            .await
            .unwrap();
        buyer.verified(work, &input).await.unwrap();
        drop(buyer);
        let now = crate::test_support::current();
        let payment = client.client().await.unwrap().pay(work, now).await.unwrap();
        let credited = service.credit(&payment).await;
        assert_eq!(
            client
                .client()
                .await
                .unwrap()
                .acknowledged(work, &credited)
                .unwrap(),
            fixture::PRICE
        );
        assert_eq!(
            service.credit(&payment).await,
            credited,
            "payment is idempotent"
        );
        service
            .with_state(|state| {
                assert_eq!(
                    state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                    fixture::PRICE
                );
                assert_eq!(state.jobs().count(), 0);
                assert!(matches!(
                    state.terminal_by_id(work).unwrap().outcome,
                    TerminalOutcome::Certified { .. }
                ));
            })
            .await
            .unwrap();
        assert!(matches!(
            client
                .client()
                .await
                .unwrap()
                .state()
                .terminal_by_id(work)
                .unwrap()
                .outcome,
            TerminalOutcome::Certified { .. }
        ));
    }

    #[tokio::test]
    async fn stale_live_stream_pauses_at_loop_admission_and_settles_once() {
        paused_stream(PauseAt::Loop, AfterPause::Resume).await;
    }

    #[tokio::test]
    async fn stale_live_stream_pauses_between_batches_and_settles_once() {
        paused_stream(PauseAt::LiveBatch, AfterPause::Resume).await;
    }

    #[tokio::test]
    async fn stale_retained_stream_pauses_between_frames_and_settles_once() {
        paused_stream(PauseAt::Retained, AfterPause::Resume).await;
    }

    #[tokio::test]
    async fn stale_stream_still_expires_at_its_signed_delivery_deadline() {
        for pause_at in [PauseAt::Loop, PauseAt::LiveBatch, PauseAt::Retained] {
            paused_stream(pause_at, AfterPause::Expire).await;
        }
    }

    #[tokio::test]
    async fn a_poisoned_endpoint_ends_parked_streams() {
        for pause_at in [PauseAt::Loop, PauseAt::LiveBatch, PauseAt::Retained] {
            paused_stream(pause_at, AfterPause::Poison).await;
        }
    }

    #[tokio::test]
    async fn stale_stream_stops_at_a_committed_close_before_readiness_refresh() {
        for pause_at in [PauseAt::Loop, PauseAt::LiveBatch, PauseAt::Retained] {
            paused_stream(pause_at, AfterPause::Close).await;
        }
    }

    #[test]
    fn batched_fetch_preserves_every_envelope_and_bounds_each_frame() {
        let key = hellas_auth::ProducerSigningKey::from_secret_bytes([1; 32]).unwrap();
        let mut builder = hellas_rpc::OutputTranscriptBuilder::new(
            hellas_rpc::scheme_id(
                hellas_rpc::Operation::Fetch,
                hellas_rpc::Assurance::ProducerSigned,
            ),
            hellas_rpc::InputCommitment::from_digest(hellas_auth::Digest::from_bytes([2; 32])),
            &key,
            hellas_rpc::protocol::invocation::output::canonicalization(),
        );
        for _ in 0..100 {
            builder.push("response.event", vec![7; 256]).unwrap();
        }
        builder.push("response.terminal", vec![8; 16]).unwrap();
        let (events, _) = builder.finish().unwrap();
        let id = Digest::from_bytes([3; 32]);
        let result = WorkResult {
            work_id: id,
            terminal_transcript_commitment: id,
            canonical_output_digest: id,
            outcome: WorkResultOutcome::Finished,
            transcript_content: crate::model::work::work_content(ContentRef::for_bytes(b"")),
            request_commitment: id,
            environment_commitment: id,
            route_commitment: id,
            contract_commitment: id,
        };
        let signature = Sig::from_bytes([4; 64]);
        let exact = WorkStreamEvent {
            outcome: Some(work_stream_event::Outcome::Prefix(
                encode_transcript(&events[..24]).unwrap(),
            )),
        }
        .encoded_len() as u32;
        assert_eq!(prefix_batches(&events, exact).next().unwrap().len(), 24);
        assert_eq!(prefix_batches(&events, exact - 1).next().unwrap().len(), 23);
        for limit in [4096, 65536, exact, exact - 1] {
            // Resuming after an arbitrary prefix must skip envelopes, not batches.
            for position in [0, 1, 47, 100] {
                let frames = result_frames(&result, &signature, &events[position..], limit)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let mut decoded = Vec::new();
                for frame in &frames {
                    assert!(frame.encoded_len() <= limit as usize);
                    let bytes = match frame.outcome.as_ref().unwrap() {
                        work_stream_event::Outcome::Prefix(bytes) => bytes,
                        work_stream_event::Outcome::Terminal(end) => &end.terminal_transcript,
                        _ => panic!("unexpected frame"),
                    };
                    decoded.extend(decode_transcript(bytes, bytes.len()).unwrap());
                }
                assert_eq!(decoded, events[position..]);
                assert!(matches!(
                    frames.last().unwrap().outcome,
                    Some(work_stream_event::Outcome::Terminal(_))
                ));
                if position == 0 {
                    assert!(frames.len() < events.len());
                }
            }
        }
    }
}

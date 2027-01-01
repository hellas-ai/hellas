//! Signed artifact chunks and one complete application result.
use hellas_auth::{ProducerSigningKey, PublicKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::{
    AdmissionFacts, Artifact, InvocationRequest, bound, domain_is, encode, error, label,
    validate_artifacts,
};
use crate::protocol::value::{CanonicalDecodeError, decode_canonical_dag_cbor};
use crate::{
    CanonicalizationId, ContentId, JsonBytes, Operation, OutputEventEnvelope,
    OutputTranscriptBuilder, scheme_id,
};

pub const ARTIFACT_CHUNK: &str = "invocation.artifact-chunk.v1";
pub const TERMINAL: &str = "invocation.terminal.v1";
pub const FAILURE: &str = "invocation.failed.v1";
// Largest v1 failure payload: [FAILURE, "execution-timeout"] (or "upstream-rejected"). Live prefixes
// leave this room so an exhausted output budget can still terminate as failed.
const LARGEST_FAILURE: [u8; 40] = [0xff; 40];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailureReason {
    Compilation,
    Execution,
    /// The caller's signed response limit rejected bytes before they were
    /// delivered. This is not evidence against the provider.
    CallerLimit,
    Cancelled,
    ExecutionTimeout,
    OutputLimit,
    /// The upstream was unreachable or failed before producing any response.
    Unavailable,
    /// The upstream refused the request itself (an HTTP 4xx before any
    /// output): the caller's error, not evidence against the provider.
    UpstreamRejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    content = "reason",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum Outcome {
    Succeeded,
    Failed(FailureReason),
}
const CANONICALIZATION: &[u8] = b"hellas.invocation.output.v1";
const RESULT_DOMAIN: &str = "hellas.invocation.result.v1";
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;

pub(crate) struct OutputBounds {
    pub events: u64,
    pub payload: u64,
    pub frame: u64,
    pub spool: u64,
}

fn cbor_header(bytes: u64) -> u64 {
    match bytes {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Reserve the signed output allowance plus its actual codec framing. A step
/// emits one event; final artifacts use MAX_CHUNK_BYTES and may each be empty.
pub(super) fn compute_bounds(limits: super::Limits) -> Result<OutputBounds, CanonicalDecodeError> {
    let bytes = limits.max_output_bytes;
    let chunks = limits
        .max_steps
        .min(bytes / 8)
        .saturating_add(bytes.div_ceil(MAX_CHUNK_BYTES as u64))
        .saturating_add(super::MAX_ARTIFACTS as u64);
    let events = chunks.saturating_add(1);
    let chunk_bytes = bytes.min(MAX_CHUNK_BYTES as u64);
    let label = "x".repeat(super::MAX_LABEL_BYTES);
    let chunk_framing = encode(&(
        ARTIFACT_CHUNK,
        ArtifactChunk {
            name: label.clone(),
            format: label.clone(),
            offset: u64::MAX,
            bytes: JsonBytes(vec![]),
        },
    ))?
    .len() as u64
        + cbor_header(chunk_bytes)
        - 1;
    let metadata = encode(&super::compute::RunMetadata {
        steps: limits.max_steps,
        stop: Some(super::compute::StopReason::Matched(u64::MAX)),
    })?;
    let terminal_bytes = encode(&(
        TERMINAL,
        Terminal {
            artifacts: (0..super::MAX_ARTIFACTS)
                .map(|_| ArtifactEnd {
                    name: label.clone(),
                    format: label.clone(),
                    bytes,
                    content_id: ContentId::from_bytes([0; 32]),
                })
                .collect(),
            metadata: JsonBytes(metadata),
        },
    ))?
    .len() as u64;
    let maximum_payload = chunk_bytes
        .saturating_add(chunk_framing)
        .max(terminal_bytes);

    let payload = bytes
        .saturating_add(chunks.saturating_mul(chunk_framing))
        .saturating_add(terminal_bytes);
    envelope_bounds(events, payload, maximum_payload)
}

/// Bound one Fetch artifact, including framing each projected JSON event and
/// splitting it into invocation chunks. The terminal contains only metadata.
#[cfg(feature = "fetch")]
pub(crate) fn fetch_bounds(
    event_bytes: u64,
    event_count: u64,
    terminal_payload: &[u8],
) -> Result<OutputBounds, CanonicalDecodeError> {
    use super::fetch::{RESPONSE_EVENTS, RESPONSE_EVENTS_FORMAT};
    let bytes = event_bytes.saturating_add(event_count.saturating_mul(4));
    let chunks = event_count.saturating_add(bytes / MAX_CHUNK_BYTES as u64);
    let framing = encode(&(
        ARTIFACT_CHUNK,
        ArtifactChunk {
            name: RESPONSE_EVENTS.into(),
            format: RESPONSE_EVENTS_FORMAT.into(),
            offset: u64::MAX,
            bytes: JsonBytes(vec![]),
        },
    ))?
    .len() as u64
        + cbor_header(MAX_CHUNK_BYTES as u64)
        - 1;
    let metadata = super::fetch::output(&[], terminal_payload)?.metadata;
    let terminal_bytes = encode(&(
        TERMINAL,
        Terminal {
            artifacts: vec![ArtifactEnd {
                name: RESPONSE_EVENTS.into(),
                format: RESPONSE_EVENTS_FORMAT.into(),
                bytes,
                content_id: ContentId::from_bytes([0; 32]),
            }],
            metadata,
        },
    ))?
    .len() as u64;
    let payload = bytes
        .saturating_add(chunks.saturating_mul(framing))
        .saturating_add(terminal_bytes);
    envelope_bounds(
        chunks.saturating_add(1),
        payload,
        bytes
            .min(MAX_CHUNK_BYTES as u64)
            .saturating_add(framing)
            .max(terminal_bytes),
    )
}

/// The exact size of a signed envelope before it is signed: signature, key and
/// digest contents do not affect their byte-string widths. No signature is
/// produced or trusted here.
fn unsigned_envelope(
    kind: &str,
    sequence: u64,
    payload: &[u8],
) -> Result<OutputEventEnvelope, CanonicalDecodeError> {
    use crate::{
        EventCommitment, InputCommitment, OutputEventBody, OutputEventBodyParts, SignedOutputEvent,
        StreamId,
    };
    use hellas_auth::{Digest, ProducerId, Signature};
    let key = PublicKey::Secp256k1([0; 33]);
    let digest = Digest::from_bytes([0; 32]);
    let body = OutputEventBody::from_parts(OutputEventBodyParts {
        scheme: scheme_id(Operation::Invoke, crate::Assurance::ProducerSigned),
        input: InputCommitment::from_digest(digest),
        stream_id: StreamId::from_digest(digest),
        sequence,
        previous_event: EventCommitment::from_digest(digest),
        kind: kind.into(),
        payload: Digest::hash(payload),
        signer: ProducerId::from_public_key(&key),
        canonicalization: canonicalization(),
    });
    let event = SignedOutputEvent::from_parts(body, Signature::Secp256k1([0; 64]), key)
        .map_err(|e| error(e.to_string()))?;
    OutputEventEnvelope::new(event, payload.to_vec()).map_err(|e| error(e.to_string()))
}

fn envelope_bounds(
    events: u64,
    payload: u64,
    maximum_payload: u64,
) -> Result<OutputBounds, CanonicalDecodeError> {
    let envelope = unsigned_envelope(ARTIFACT_CHUNK, u64::MAX, &[])?;
    let envelope_framing = encode(&envelope)?.len() as u64 + cbor_header(maximum_payload) - 1;
    // The envelope's Vec<u8> serializes as a CBOR integer array (at most two
    // bytes per byte). Reserve both that wire form and the retained-memory
    // accounting used by signers and grant delivery.
    let event_framing = envelope_framing
        .max((4 * std::mem::size_of::<OutputEventEnvelope>() + ARTIFACT_CHUNK.len()) as u64)
        .max(1024);
    Ok(OutputBounds {
        events,
        payload,
        frame: maximum_payload
            .saturating_mul(2)
            .saturating_add(event_framing),
        spool: payload
            .saturating_mul(2)
            .saturating_add(events.saturating_mul(event_framing))
            .saturating_add(cbor_header(events)),
    })
}

#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    #[error("invocation result exceeds its byte budget")]
    Limit,
    #[error(transparent)]
    Invalid(#[from] CanonicalDecodeError),
}
fn stream_error(message: impl Into<String>) -> OutputError {
    OutputError::Invalid(error(message))
}

/// The normalized answer: artifact identities and application-owned terminal
/// metadata. Host timings and transport chunk sizes do not enter this value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvocationOutput {
    pub outcome: Outcome,
    pub artifacts: Vec<Artifact>,
    pub metadata: JsonBytes,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactChunk {
    pub name: String,
    pub format: String,
    pub offset: u64,
    pub bytes: JsonBytes,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactEnd {
    name: String,
    format: String,
    bytes: u64,
    content_id: ContentId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terminal {
    artifacts: Vec<ArtifactEnd>,
    metadata: JsonBytes,
}

fn artifact_ends<'a>(
    artifacts: impl Iterator<Item = &'a Artifact>,
) -> Result<Vec<ArtifactEnd>, CanonicalDecodeError> {
    artifacts
        .map(|a| {
            Ok(ArtifactEnd {
                name: a.name.clone(),
                format: a.format.clone(),
                bytes: a.bytes.0.len() as u64,
                content_id: a.content_id()?,
            })
        })
        .collect()
}

impl InvocationOutput {
    pub const fn is_success(&self) -> bool {
        matches!(self.outcome, Outcome::Succeeded)
    }
    fn terminal(&self) -> Result<Terminal, CanonicalDecodeError> {
        validate_artifacts(&self.artifacts)?;
        Ok(Terminal {
            artifacts: artifact_ends(self.artifacts.iter())?,
            metadata: self.metadata.clone(),
        })
    }

    /// The result content identity binds complete artifact bytes through their
    /// typed identities and excludes only transport chunk boundaries.
    pub fn content_id(&self) -> Result<ContentId, CanonicalDecodeError> {
        let terminal = self.terminal()?;
        let bytes = match self.outcome {
            Outcome::Succeeded => encode(&(RESULT_DOMAIN, terminal))?,
            Outcome::Failed(reason) => {
                if !self.metadata.0.is_empty() {
                    return Err(error("failed invocation cannot carry success metadata"));
                }
                encode(&(RESULT_DOMAIN, FAILURE, reason, terminal.artifacts))?
            }
        };
        Ok(ContentId::hash(&bytes))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn sign(
        &self,
        request: &InvocationRequest,
        key: &ProducerSigningKey,
        chunk_size: usize,
    ) -> Result<SignedOutput, OutputError> {
        let mut stream = OutputStream::new(request, key, super::MAX_INVOCATION_BYTES)?;
        if let Outcome::Failed(reason) = self.outcome {
            self.content_id()?;
            if chunk_size == 0 || chunk_size > MAX_CHUNK_BYTES {
                return Err(stream_error("invalid invocation chunk size"));
            }
            for artifact in &self.artifacts {
                for (i, bytes) in artifact.bytes.0.chunks(chunk_size).enumerate() {
                    stream.push(
                        &artifact.name,
                        &artifact.format,
                        (i * chunk_size) as u64,
                        bytes,
                    )?;
                }
                if artifact.bytes.0.is_empty() {
                    stream.push(&artifact.name, &artifact.format, 0, &[])?;
                }
            }
            return stream.fail(reason);
        }
        stream.finish(self.clone(), chunk_size)
    }
}

/// An invocation and its complete, immutable chain of signed events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedOutput {
    output: InvocationOutput,
    events: Vec<OutputEventEnvelope>,
}

impl std::ops::Deref for SignedOutput {
    type Target = [OutputEventEnvelope];

    fn deref(&self) -> &Self::Target {
        &self.events
    }
}

impl SignedOutput {
    pub fn output(&self) -> &InvocationOutput {
        &self.output
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn into_events(self) -> Vec<OutputEventEnvelope> {
        self.events
    }

    pub fn check(
        self,
        input: &super::PreparedInvocation,
        policy: &super::InvocationPolicy,
        facts: AdmissionFacts,
    ) -> Result<(super::VerifiedOutput, Vec<OutputEventEnvelope>), CanonicalDecodeError> {
        let end = self
            .events
            .last()
            .ok_or_else(|| error("missing invocation terminal"))?
            .event();
        if end.body().input() != input.request.input_commitment()? {
            return Err(error("signed output belongs to another invocation"));
        }
        let mut transcript = Transcript::new(facts, end.body().input(), end.event_commitment());
        for event in &self.events {
            transcript.push(event)?;
        }
        let verified = input.check_output(policy, self.output, transcript)?;
        Ok((verified, self.events))
    }
}

/// Sign generic artifact prefixes as they become available. The final result
/// must contain every published byte unchanged; it may append unstreamed tails.
/// Artifacts can interleave, while each artifact's byte offsets stay contiguous.
pub struct OutputStream<'a> {
    inner: OutputTranscriptBuilder<'a>,
    artifacts: BTreeMap<String, Artifact>,
    payload_bytes: usize,
    maximum_payload_bytes: usize,
    transport: Option<Transport>,
}

/// Work supplies the size of a framed prefix or terminal, and any additional
/// per-event charge enforced by its delivery cache. Check a failure before
/// reserving a worker, even if the upstream never produces a response.
#[derive(Clone, Copy)]
pub struct OutputBudget {
    bounds: AdmissionFacts,
    frame_len: fn(usize, bool) -> usize,
    cache_charge: Option<fn(usize) -> usize>,
}

impl OutputBudget {
    pub fn new(
        bounds: AdmissionFacts,
        frame_len: fn(usize, bool) -> usize,
        cache_charge: Option<fn(usize) -> usize>,
    ) -> Result<Self, OutputError> {
        let budget = Self {
            bounds,
            frame_len,
            cache_charge,
        };
        if bounds.max_transcript_payload_bytes < LARGEST_FAILURE.len() as u64 {
            return Err(OutputError::Limit);
        }
        Transport::new(budget).charged(FAILURE, &LARGEST_FAILURE)?;
        Ok(budget)
    }
}

#[derive(Clone, Copy)]
struct Transport {
    budget: OutputBudget,
    events: u64,
    encoded: u64,
    retained: u64,
    cached: u64,
}

impl Transport {
    fn new(budget: OutputBudget) -> Self {
        Self {
            budget,
            events: 0,
            encoded: 0,
            retained: 0,
            cached: 0,
        }
    }

    /// The use after one more event, sized before it is signed.
    fn charged(mut self, kind: &str, payload: &[u8]) -> Result<Self, OutputError> {
        let event = unsigned_envelope(kind, self.events, payload)?;
        let bytes = encode(&event)?.len();
        let frame = (self.budget.frame_len)(bytes, kind != ARTIFACT_CHUNK);
        let charge = self
            .budget
            .cache_charge
            .map_or(0, |cost| cost(payload.len()));
        let retained = kind.len() + payload.len() + 4 * std::mem::size_of::<OutputEventEnvelope>();
        self.events += 1;
        self.encoded += bytes as u64;
        self.retained += retained as u64;
        self.cached += charge as u64;
        let bounds = self.budget.bounds;
        if self.events > bounds.max_output_events
            || frame.max(charge) > bounds.max_encoded_result_frame as usize
            || frame > hellas_wire::frame::MAX_FRAME_BYTES
            || self.encoded + cbor_header(self.events) > bounds.max_spool_bytes
            || self.retained.max(self.cached) > bounds.max_spool_bytes
        {
            return Err(OutputError::Limit);
        }
        Ok(self)
    }
}

impl<'a> OutputStream<'a> {
    pub fn new(
        request: &InvocationRequest,
        key: &'a ProducerSigningKey,
        maximum_payload_bytes: usize,
    ) -> Result<Self, OutputError> {
        if request.runner_public_key != key.public_key() {
            return Err(stream_error(
                "invocation runner differs from its signing provider",
            ));
        }
        Ok(Self {
            inner: OutputTranscriptBuilder::new(
                scheme_id(Operation::Invoke, request.assurance),
                request.input_commitment()?,
                key,
                canonicalization(),
            ),
            artifacts: BTreeMap::new(),
            payload_bytes: 0,
            maximum_payload_bytes,
            transport: None,
        })
    }

    /// Like [`Self::new`], but no event is signed unless the transcript still
    /// fits every bound of its preflighted delivery budget.
    pub fn admitted(
        request: &InvocationRequest,
        key: &'a ProducerSigningKey,
        budget: OutputBudget,
    ) -> Result<Self, OutputError> {
        let maximum =
            usize::try_from(budget.bounds.max_transcript_payload_bytes).unwrap_or(usize::MAX);
        let mut stream = Self::new(request, key, maximum)?;
        stream.transport = Some(Transport::new(budget));
        Ok(stream)
    }

    /// The artifact bytes signed so far.
    pub fn artifacts(&self) -> Vec<Artifact> {
        self.artifacts.values().cloned().collect()
    }

    pub fn fail(mut self, reason: FailureReason) -> Result<SignedOutput, OutputError> {
        let payload = encode(&(FAILURE, reason))?;
        self.reserve(FAILURE, &payload, false)?;
        self.inner
            .push(FAILURE, payload)
            .map_err(|e| stream_error(e.to_string()))?;
        let output = InvocationOutput {
            outcome: Outcome::Failed(reason),
            artifacts: std::mem::take(&mut self.artifacts).into_values().collect(),
            metadata: JsonBytes(Vec::new()),
        };
        self.signed(output)
    }

    fn signed(self, output: InvocationOutput) -> Result<SignedOutput, OutputError> {
        let (events, _) = self
            .inner
            .finish()
            .map_err(|e| stream_error(e.to_string()))?;
        Ok(SignedOutput { output, events })
    }

    pub fn push(
        &mut self,
        name: &str,
        format: &str,
        offset: u64,
        bytes: &[u8],
    ) -> Result<OutputEventEnvelope, OutputError> {
        self.push_inner(name, format, offset, bytes, true)
    }

    fn push_inner(
        &mut self,
        name: &str,
        format: &str,
        offset: u64,
        bytes: &[u8],
        reserve_failure: bool,
    ) -> Result<OutputEventEnvelope, OutputError> {
        label(name)?;
        label(format)?;
        if bytes.len() > MAX_CHUNK_BYTES {
            return Err(stream_error("oversize artifact chunk"));
        }
        if let Some(previous) = self.artifacts.get(name) {
            if previous.format != format
                || previous.bytes.0.len() as u64 != offset
                || offset == 0
                || bytes.is_empty()
            {
                return Err(stream_error("artifact chunk is not contiguous"));
            }
        } else if offset != 0 || self.artifacts.len() >= super::MAX_ARTIFACTS {
            return Err(stream_error("invalid artifact start"));
        }
        let chunk = ArtifactChunk {
            name: name.into(),
            format: format.into(),
            offset,
            bytes: JsonBytes(bytes.to_vec()),
        };
        let payload = encode(&(ARTIFACT_CHUNK, chunk))?;
        let transport = self.reserve(ARTIFACT_CHUNK, &payload, reserve_failure)?;
        let event = self
            .inner
            .push_envelope(ARTIFACT_CHUNK, payload)
            .map_err(|e| stream_error(e.to_string()))?;
        self.transport = transport;
        self.payload_bytes += event.payload().len();
        self.artifacts
            .entry(name.into())
            .or_insert_with(|| Artifact::new(name, format, Vec::new()))
            .bytes
            .0
            .extend_from_slice(bytes);
        Ok(event)
    }

    /// Check that one more event fits, with a failure after it if asked, and
    /// return the transport use to record once it is signed.
    fn reserve(
        &self,
        kind: &str,
        payload: &[u8],
        then_failure: bool,
    ) -> Result<Option<Transport>, OutputError> {
        let failure = if then_failure {
            LARGEST_FAILURE.len()
        } else {
            0
        };
        if self
            .payload_bytes
            .checked_add(payload.len() + failure)
            .is_none_or(|n| n > self.maximum_payload_bytes)
        {
            return Err(OutputError::Limit);
        }
        let Some(transport) = self.transport else {
            return Ok(None);
        };
        let transport = transport.charged(kind, payload)?;
        if then_failure {
            transport.charged(FAILURE, &LARGEST_FAILURE)?;
        }
        Ok(Some(transport))
    }

    /// Complete the signed transcript, after checking already published prefixes
    /// against the final artifacts. The returned transcript includes live events.
    pub fn finish(
        mut self,
        output: InvocationOutput,
        chunk_size: usize,
    ) -> Result<SignedOutput, OutputError> {
        self.append_completion(&output, chunk_size, &mut || None)?;
        self.signed(output)
    }

    /// Finish one execution, or authenticate its failure after the previously
    /// published prefix. Locally signed but unpublished tails are discarded.
    #[cfg(test)]
    pub(super) fn finish_or_fail(
        self,
        output: InvocationOutput,
        chunk_size: usize,
    ) -> Result<SignedOutput, OutputError> {
        self.finish_or_fail_checked(output, chunk_size, || None, |_| Ok(()))
    }

    /// Finish one execution, checking `before_terminal` during chunk assembly
    /// and immediately before signing the success terminal so an expired or
    /// cancelled execution never signs a local `Outcome::Succeeded`.
    /// If publication stops, end the exact published prefix with a failure.
    pub fn finish_or_fail_checked(
        mut self,
        output: InvocationOutput,
        chunk_size: usize,
        mut before_terminal: impl FnMut() -> Option<FailureReason>,
        mut publish: impl FnMut(&OutputEventEnvelope) -> Result<(), FailureReason>,
    ) -> Result<SignedOutput, OutputError> {
        let mut published = self.inner.events().len();
        let reason = match self.append_completion(&output, chunk_size, &mut before_terminal) {
            Ok(None) => {
                let tail = &self.inner.events()[published..];
                let Err(reason) = tail.iter().try_for_each(|event| {
                    publish(event)?;
                    published += 1;
                    Ok(())
                }) else {
                    return self.signed(output);
                };
                reason
            }
            Ok(Some(reason)) => reason,
            Err(OutputError::Limit) => FailureReason::OutputLimit,
            Err(_) => FailureReason::Execution,
        };
        drop(output);
        if self.inner.events().len() == published {
            return self.fail(reason);
        }
        self.inner.truncate(published);
        self.artifacts.clear();
        self.payload_bytes = 0;
        self.transport = self.transport.map(|used| Transport::new(used.budget));
        let mut prefix = ArtifactPrefix::default();
        for event in self.inner.events() {
            self.transport = self.reserve(ARTIFACT_CHUNK, event.payload(), false)?;
            self.payload_bytes += event.payload().len();
            append(&mut self.artifacts, &prefix.push(event)?);
        }
        self.fail(reason)
    }

    fn append_completion(
        &mut self,
        output: &InvocationOutput,
        chunk_size: usize,
        before_terminal: &mut dyn FnMut() -> Option<FailureReason>,
    ) -> Result<Option<FailureReason>, OutputError> {
        if !output.is_success() {
            return Err(stream_error(
                "failed invocation cannot have a success terminal",
            ));
        }
        let terminal = output.terminal()?;
        if chunk_size == 0 || chunk_size > MAX_CHUNK_BYTES {
            return Err(stream_error("invalid invocation chunk size"));
        }
        for (name, prefix) in &self.artifacts {
            let artifact = output
                .artifacts
                .iter()
                .find(|a| a.name == *name)
                .ok_or_else(|| {
                    stream_error("published artifact is missing from the final result")
                })?;
            if artifact.format != prefix.format || !artifact.bytes.0.starts_with(&prefix.bytes.0) {
                return Err(stream_error(
                    "final artifact differs from its published prefix",
                ));
            }
        }
        for artifact in &output.artifacts {
            let mut offset = self.artifacts.get(&artifact.name).map(|a| a.bytes.0.len());
            while offset.is_none() || offset.is_some_and(|n| n < artifact.bytes.0.len()) {
                if let Some(reason) = before_terminal() {
                    return Ok(Some(reason));
                }
                let start = offset.unwrap_or(0);
                let end = artifact.bytes.0.len().min(start + chunk_size);
                self.push_inner(
                    &artifact.name,
                    &artifact.format,
                    start as u64,
                    &artifact.bytes.0[start..end],
                    false,
                )?;
                offset = Some(end);
            }
        }
        let payload = encode(&(TERMINAL, terminal))?;
        self.reserve(TERMINAL, &payload, false)?;
        if let Some(reason) = before_terminal() {
            return Ok(Some(reason));
        }
        self.inner
            .push(TERMINAL, payload)
            .map_err(|e| stream_error(e.to_string()))?;
        Ok(None)
    }
}

pub fn canonicalization() -> CanonicalizationId {
    CanonicalizationId::from_bytes(CANONICALIZATION)
}

/// Bounded semantic state for live delivery. Signature/chain verification is
/// performed by the common stream verifier before this method is called.
#[derive(Default)]
pub struct ArtifactPrefix {
    artifacts: BTreeMap<String, (String, u64)>,
}

impl ArtifactPrefix {
    pub fn validate(&mut self, event: &OutputEventEnvelope) -> Result<(), CanonicalDecodeError> {
        self.push(event).map(|_| ())
    }

    /// Decode a chunk and advance its contiguous artifact prefix. Call only
    /// after authenticating the event's producer, request and signature chain.
    /// The stream verifier checks the final artifact at its terminal.
    pub fn push(
        &mut self,
        event: &OutputEventEnvelope,
    ) -> Result<ArtifactChunk, CanonicalDecodeError> {
        if event.event().body().kind() != ARTIFACT_CHUNK
            || event.event().body().canonicalization() != canonicalization()
        {
            return Err(error("wrong invocation artifact event"));
        }
        bound(event.payload(), MAX_CHUNK_BYTES + 2048)?;
        let (domain, chunk): (String, ArtifactChunk) = decode_canonical_dag_cbor(event.payload())?;
        domain_is(&domain, ARTIFACT_CHUNK)?;
        label(&chunk.name)?;
        label(&chunk.format)?;
        if chunk.bytes.0.len() > MAX_CHUNK_BYTES {
            return Err(error("oversize artifact chunk"));
        }
        let previous = self.artifacts.get(&chunk.name);
        if let Some((format, bytes)) = previous {
            if *format != chunk.format
                || *bytes != chunk.offset
                || chunk.offset == 0
                || chunk.bytes.0.is_empty()
            {
                return Err(error("artifact chunk is not contiguous"));
            }
        } else if chunk.offset != 0 || self.artifacts.len() >= super::MAX_ARTIFACTS {
            return Err(error("invalid artifact start"));
        }
        let end = chunk
            .offset
            .checked_add(chunk.bytes.0.len() as u64)
            .ok_or_else(|| error("artifact length overflow"))?;
        self.artifacts
            .insert(chunk.name.clone(), (chunk.format.clone(), end));
        Ok(chunk)
    }
}

/// Each canonical array member is independent. Only the header needs the final count.
pub(super) struct Transcript {
    pub(super) facts: AdmissionFacts,
    pub(super) input: crate::InputCommitment,
    pub(super) last: crate::EventCommitment,
    bytes: Vec<u8>,
    count: u64,
    payload: u64,
}

impl Transcript {
    fn new(
        facts: AdmissionFacts,
        input: crate::InputCommitment,
        last: crate::EventCommitment,
    ) -> Self {
        Self {
            facts,
            input,
            last,
            bytes: Vec::new(),
            count: 0,
            payload: 0,
        }
    }

    fn push(&mut self, event: &OutputEventEnvelope) -> Result<(), CanonicalDecodeError> {
        self.count += 1;
        self.payload += event.payload().len() as u64;
        if self.count > self.facts.max_output_events
            || self.payload > self.facts.max_transcript_payload_bytes
        {
            return Err(error(
                "invocation transcript exceeds event or payload bounds",
            ));
        }
        let encoded = encode(event)?;
        if encoded.len() > self.facts.max_encoded_result_frame as usize {
            return Err(error("invocation output frame exceeds its bound"));
        }
        if self.bytes.len() as u64 + encoded.len() as u64 + cbor_header(self.count)
            > self.facts.max_spool_bytes
        {
            return Err(error("invocation transcript exceeds its spool bound"));
        }
        self.bytes.extend_from_slice(&encoded);
        Ok(())
    }

    pub(super) fn finish(mut self) -> Vec<u8> {
        let mut header = crate::DagCborEncoder::new();
        header.array(self.count);
        self.bytes.splice(..0, header.into_bytes());
        self.bytes
    }
}

/// Incremental authentication shared by paid delivery and direct execution.
/// No application bytes are released before their signature, chain position,
/// canonical encoding and contiguous artifact offset have been checked.
pub struct StreamVerifier {
    request: InvocationRequest,
    prefix: ArtifactPrefix,
    artifacts: BTreeMap<String, Artifact>,
    transcript: Transcript,
    output: Option<InvocationOutput>,
}

impl StreamVerifier {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(
        request: InvocationRequest,
        provider: PublicKey,
        budget: usize,
    ) -> Result<Self, CanonicalDecodeError> {
        let hard = super::MAX_INVOCATION_BYTES;
        let facts = AdmissionFacts {
            fetch: None,
            limits: super::Limits {
                max_upload_bytes: hard as u64,
                max_output_bytes: budget as u64,
                max_steps: u64::MAX,
                execution_timeout_ms: u64::MAX,
            },
            capacity_domain: super::CapacityDomain::Gpu,
            retention: crate::Retention::Retain,
            max_encoded_prepared_input: hard as u32,
            max_encoded_result_frame: hard as u32,
            max_spool_bytes: hard as u64,
            max_output_events: u64::MAX,
            max_transcript_payload_bytes: budget as u64,
        };
        Self::admitted(&request, provider, facts)
    }

    pub fn admitted(
        request: &InvocationRequest,
        provider: PublicKey,
        facts: AdmissionFacts,
    ) -> Result<Self, CanonicalDecodeError> {
        if request.runner_public_key != provider {
            return Err(error(
                "invocation runner differs from the expected provider",
            ));
        }
        let input = request.input_commitment()?;
        let genesis = crate::output_genesis(input, crate::StreamId::from_input_commitment(input));
        Ok(Self {
            request: request.clone(),
            prefix: ArtifactPrefix::default(),
            artifacts: BTreeMap::new(),
            transcript: Transcript::new(facts, input, genesis),
            output: None,
        })
    }

    /// Return the authenticated event for progress, or None for the signed end.
    /// Discard the verifier after any error.
    pub fn push(
        &mut self,
        event: OutputEventEnvelope,
    ) -> Result<Option<OutputEventEnvelope>, CanonicalDecodeError> {
        if self.output.is_some() {
            return Err(error("event after invocation terminal"));
        }
        self.transcript.last = crate::verify_output_event_continuation(
            scheme_id(Operation::Invoke, self.request.assurance),
            self.transcript.input,
            &self.request.runner_public_key,
            self.transcript.count,
            self.transcript.last,
            &event,
        )
        .map_err(|e| error(e.to_string()))?;
        if event.event().body().canonicalization() != canonicalization() {
            return Err(error("wrong invocation output canonicalization"));
        }
        self.transcript.push(&event)?;
        match event.event().body().kind() {
            ARTIFACT_CHUNK => append(&mut self.artifacts, &self.prefix.push(&event)?),
            TERMINAL | FAILURE => {
                let (mut output, expected) = ending(&event)?;
                if output.is_success() && artifact_ends(self.artifacts.values())? != expected {
                    return Err(error("terminal artifacts do not match delivered bytes"));
                }
                output.artifacts = std::mem::take(&mut self.artifacts).into_values().collect();
                self.output = Some(output);
            }
            _ => return Err(error("unknown invocation output event")),
        }
        Ok(self.output.is_none().then_some(event))
    }

    /// Apply admission and application rules to the authenticated stream.
    pub fn finish_admitted(
        self,
        input: &super::PreparedInvocation,
        policy: &super::InvocationPolicy,
        facts: AdmissionFacts,
    ) -> Result<super::VerifiedOutput, CanonicalDecodeError> {
        if self.request != input.request || self.transcript.facts != facts {
            return Err(error("invocation stream differs from admission"));
        }
        let output = self
            .output
            .ok_or_else(|| error("missing invocation terminal"))?;
        input.check_output(policy, output, self.transcript)
    }
}

fn failure_reason(event: &OutputEventEnvelope) -> Result<FailureReason, CanonicalDecodeError> {
    domain_is(event.event().body().kind(), FAILURE)?;
    bound(event.payload(), LARGEST_FAILURE.len())?;
    let (domain, reason): (String, FailureReason) = decode_canonical_dag_cbor(event.payload())?;
    domain_is(&domain, FAILURE)?;
    Ok(reason)
}

fn append(artifacts: &mut BTreeMap<String, Artifact>, chunk: &ArtifactChunk) {
    artifacts
        .entry(chunk.name.clone())
        .or_insert_with(|| Artifact::new(&chunk.name, &chunk.format, Vec::new()))
        .bytes
        .0
        .extend_from_slice(chunk.bytes.as_bytes());
}

fn ending(
    event: &OutputEventEnvelope,
) -> Result<(InvocationOutput, Vec<ArtifactEnd>), CanonicalDecodeError> {
    let (outcome, metadata, expected) = match event.event().body().kind() {
        FAILURE => (
            Outcome::Failed(failure_reason(event)?),
            JsonBytes(Vec::new()),
            Vec::new(),
        ),
        TERMINAL => {
            let (domain, terminal): (String, Terminal) =
                decode_canonical_dag_cbor(event.payload())?;
            domain_is(&domain, TERMINAL)?;
            (Outcome::Succeeded, terminal.metadata, terminal.artifacts)
        }
        _ => return Err(error("missing invocation terminal")),
    };
    Ok((
        InvocationOutput {
            outcome,
            metadata,
            artifacts: Vec::new(),
        },
        expected,
    ))
}

/// Reassemble a previously checked local transcript. This does not authenticate it.
pub fn decode_retained(
    events: &[OutputEventEnvelope],
) -> Result<InvocationOutput, CanonicalDecodeError> {
    let (end, prefix) = events
        .split_last()
        .ok_or_else(|| error("missing invocation terminal"))?;
    let (mut output, _) = ending(end)?;
    let mut artifacts = BTreeMap::new();
    for event in prefix {
        let (_, chunk): (String, ArtifactChunk) = decode_canonical_dag_cbor(event.payload())?;
        append(&mut artifacts, &chunk);
    }
    output.artifacts = artifacts.into_values().collect();
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Assurance;

    fn request(key: &ProducerSigningKey) -> InvocationRequest {
        InvocationRequest {
            execution_environment: ContentId::hash(b"generic source"),
            input: ContentId::hash(b"generic arguments"),
            runner_public_key: key.public_key(),
            nonce: [3; 32],
            assurance: Assurance::ProducerSigned,
            retain: false,
        }
    }
    fn result() -> InvocationOutput {
        InvocationOutput {
            outcome: Outcome::Succeeded,
            artifacts: vec![
                Artifact::new("a", "bytes-v1", vec![1, 2, 3, 4]),
                Artifact::new("b", "bytes-v1", vec![5, 6, 7]),
                Artifact::new("empty", "bytes-v1", vec![]),
            ],
            metadata: JsonBytes(vec![42]),
        }
    }
    #[test]
    fn live_interleaved_prefixes_finish_as_the_same_normalized_result() {
        let key = ProducerSigningKey::from_secret_bytes([2; 32]).unwrap();
        let request = request(&key);
        let output = result();
        let mut stream = OutputStream::new(&request, &key, 65536).unwrap();
        let mut prefix = ArtifactPrefix::default();
        let first = stream.push("b", "bytes-v1", 0, &[5]).unwrap();
        prefix.validate(&first).unwrap();
        prefix
            .validate(&stream.push("a", "bytes-v1", 0, &[1, 2]).unwrap())
            .unwrap();
        prefix
            .validate(&stream.push("b", "bytes-v1", 1, &[6]).unwrap())
            .unwrap();
        let events = stream.finish(output.clone(), 1).unwrap();
        assert_eq!(events[0], first);
        assert_eq!(decode_retained(&events).unwrap(), output);
        let whole = output.sign(&request, &key, MAX_CHUNK_BYTES).unwrap();
        assert_eq!(
            decode_retained(&whole).unwrap().content_id().unwrap(),
            output.content_id().unwrap()
        );
        for event in &events[3..events.len() - 1] {
            prefix.validate(event).unwrap();
        }
    }
    #[test]
    fn rejected_chunks_do_not_advance_the_stream() {
        let key = ProducerSigningKey::from_secret_bytes([2; 32]).unwrap();
        let request = request(&key);
        let mut stream = OutputStream::new(&request, &key, 65536).unwrap();
        stream.push("a", "bytes-v1", 0, &[1]).unwrap();
        for (format, offset, bytes) in [
            ("different", 1, vec![2]),
            ("bytes-v1", 2, vec![2]),
            ("bytes-v1", 0, vec![2]),
            ("bytes-v1", 1, vec![]),
            ("bytes-v1", 1, vec![0; MAX_CHUNK_BYTES + 1]),
        ] {
            assert!(stream.push("a", format, offset, &bytes).is_err());
        }
        assert!(stream.push("missing", "bytes-v1", 1, &[0]).is_err());
        stream.push("a", "bytes-v1", 1, &[2]).unwrap();
        let output = result();
        let events = stream.finish(output.clone(), 2).unwrap();
        assert_eq!(decode_retained(&events).unwrap(), output);
    }
    #[test]
    fn completion_rejects_changed_removed_or_truncated_prefixes() {
        let key = ProducerSigningKey::from_secret_bytes([2; 32]).unwrap();
        let request = request(&key);
        for change in 0..4 {
            let mut stream = OutputStream::new(&request, &key, 65536).unwrap();
            stream.push("a", "bytes-v1", 0, &[1, 2]).unwrap();
            let mut output = result();
            match change {
                0 => output.artifacts[0].bytes.0[0] = 9,
                1 => {
                    output.artifacts.remove(0);
                }
                2 => output.artifacts[0].bytes.0.truncate(1),
                _ => output.artifacts[0].format = "changed".into(),
            }
            assert!(stream.finish(output, 2).is_err());
        }
    }
    #[test]
    fn payload_budget_covers_live_chunks_and_the_terminal() {
        let key = ProducerSigningKey::from_secret_bytes([2; 32]).unwrap();
        let request = request(&key);
        let mut stream = OutputStream::new(&request, &key, 0).unwrap();
        assert!(stream.push("a", "bytes-v1", 0, &[1]).is_err());
        let output = result();
        let complete = output.sign(&request, &key, 2).unwrap();
        let size = complete.iter().map(|e| e.payload().len()).sum::<usize>();
        assert!(
            OutputStream::new(&request, &key, size - 1)
                .unwrap()
                .finish(output.clone(), 2)
                .is_err()
        );
        assert!(
            OutputStream::new(&request, &key, size)
                .unwrap()
                .finish(output, 2)
                .is_ok()
        );
    }
    #[test]
    fn valid_signatures_do_not_make_invalid_offsets_or_prefixes_valid() {
        let key = ProducerSigningKey::from_secret_bytes([2; 32]).unwrap();
        let request = request(&key);
        for offset in [0, 2, u64::MAX] {
            let mut signed = OutputTranscriptBuilder::new(
                scheme_id(Operation::Invoke, request.assurance),
                request.input_commitment().unwrap(),
                &key,
                canonicalization(),
            );
            for (offset, bytes) in [(0, vec![1]), (offset, vec![2])] {
                let chunk = ArtifactChunk {
                    name: "a".into(),
                    format: "bytes-v1".into(),
                    offset,
                    bytes: JsonBytes(bytes),
                };
                signed
                    .push(ARTIFACT_CHUNK, encode(&(ARTIFACT_CHUNK, chunk)).unwrap())
                    .unwrap();
            }
            signed
                .push(
                    TERMINAL,
                    encode(&(TERMINAL, result().terminal().unwrap())).unwrap(),
                )
                .unwrap();
            let events = signed.finish().unwrap().0;
            let mut verifier =
                StreamVerifier::new(request.clone(), key.public_key(), 65536).unwrap();
            verifier.push(events[0].clone()).unwrap();
            assert!(verifier.push(events[1].clone()).is_err());
        }
    }
    const REASONS: [FailureReason; 8] = [
        FailureReason::Compilation,
        FailureReason::Execution,
        FailureReason::CallerLimit,
        FailureReason::Cancelled,
        FailureReason::ExecutionTimeout,
        FailureReason::OutputLimit,
        FailureReason::Unavailable,
        FailureReason::UpstreamRejected,
    ];

    #[test]
    fn exhausted_live_output_still_has_room_for_every_signed_failure() {
        let key = ProducerSigningKey::from_secret_bytes([8; 32]).unwrap();
        let request = request(&key);
        let mut measure = OutputStream::new(&request, &key, 65536).unwrap();
        let first = measure.push("a", "bytes-v1", 0, &[1]).unwrap();
        let second = measure.push("a", "bytes-v1", 1, &[2]).unwrap();
        let failure_bytes = REASONS
            .iter()
            .map(|reason| encode(&(FAILURE, reason)).unwrap().len())
            .max()
            .unwrap();
        let budget = first.payload().len() + second.payload().len() + failure_bytes - 1;
        for reason in REASONS {
            let mut stream = OutputStream::new(&request, &key, budget).unwrap();
            stream.push("a", "bytes-v1", 0, &[1]).unwrap();
            assert!(matches!(
                stream.push("a", "bytes-v1", 1, &[2]),
                Err(OutputError::Limit)
            ));
            let SignedOutput { output, events } = stream.fail(reason).unwrap();
            assert_eq!(output.outcome, Outcome::Failed(reason));
            assert!(!output.is_success());
            assert_eq!(
                output.artifacts,
                vec![Artifact::new("a", "bytes-v1", vec![1])]
            );
            assert_eq!(events.len(), 2);
            assert!(events.iter().map(|e| e.payload().len()).sum::<usize>() <= budget);
            let mut incremental =
                StreamVerifier::new(request.clone(), key.public_key(), budget).unwrap();
            for event in events.clone() {
                incremental.push(event).unwrap();
            }
            assert_eq!(decode_retained(&events).unwrap(), output);
            assert_eq!(incremental.output.as_ref(), Some(&output));
            assert_ne!(
                output.content_id().unwrap(),
                InvocationOutput {
                    outcome: Outcome::Succeeded,
                    ..output.clone()
                }
                .content_id()
                .unwrap()
            );
        }
    }

    #[test]
    fn failed_completion_discards_locally_signed_unpublished_tails() {
        let key = ProducerSigningKey::from_secret_bytes([8; 32]).unwrap();
        let request = request(&key);
        let mut facts = StreamVerifier::new(request.clone(), key.public_key(), 512)
            .unwrap()
            .transcript
            .facts;
        facts.max_output_events = 2;
        let budget = OutputBudget::new(facts, |len, _| len, None).unwrap();
        let mut stream = OutputStream::admitted(&request, &key, budget).unwrap();
        let first = stream.push("a", "bytes-v1", 0, &[1]).unwrap();
        let SignedOutput { output, events } = stream.finish_or_fail(result(), 64).unwrap();
        assert_eq!(output.outcome, Outcome::Failed(FailureReason::OutputLimit));
        assert_eq!(
            output.artifacts,
            vec![Artifact::new("a", "bytes-v1", vec![1])]
        );
        assert_eq!(events.len(), 2);
        assert_eq!(events[0], first);
        assert_eq!(
            events[1].event().body().previous_event(),
            first.event_commitment()
        );
        assert_eq!(decode_retained(&events).unwrap(), output);
    }

    #[test]
    fn interruption_ends_only_the_published_prefix() {
        let key = ProducerSigningKey::from_secret_bytes([8; 32]).unwrap();
        let request = request(&key);
        let mut first = None;
        let signed = OutputStream::new(&request, &key, 65536)
            .unwrap()
            .finish_or_fail_checked(
                result(),
                1,
                || None,
                |event| {
                    if first.is_some() {
                        return Err(FailureReason::Cancelled);
                    }
                    first = Some(event.clone());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(signed[0], first.unwrap());
        assert_eq!(signed.len(), 2);
        assert_eq!(
            signed.output().outcome,
            Outcome::Failed(FailureReason::Cancelled)
        );
        let mut verifier = StreamVerifier::new(request, key.public_key(), 65536).unwrap();
        for event in signed.iter() {
            verifier.push(event.clone()).unwrap();
        }
        assert_eq!(verifier.output.as_ref(), Some(signed.output()));
    }

    #[test]
    fn failed_outcome_and_reason_are_authenticated_and_cannot_be_continued() {
        let key = ProducerSigningKey::from_secret_bytes([8; 32]).unwrap();
        let request = request(&key);
        let SignedOutput { output, events } = OutputStream::new(&request, &key, 65536)
            .unwrap()
            .fail(FailureReason::Cancelled)
            .unwrap();
        let mut other = output.clone();
        other.outcome = Outcome::Failed(FailureReason::ExecutionTimeout);
        assert_ne!(output.content_id().unwrap(), other.content_id().unwrap());
        let old = events[0].event();
        let body = old.body();
        let payload = encode(&(FAILURE, FailureReason::ExecutionTimeout)).unwrap();
        let changed = crate::OutputEventBody::from_parts(crate::OutputEventBodyParts {
            scheme: body.scheme(),
            input: body.input(),
            stream_id: body.stream_id(),
            sequence: body.sequence(),
            previous_event: body.previous_event(),
            kind: body.kind().into(),
            payload: hellas_auth::Digest::hash(&payload),
            signer: body.signer(),
            canonicalization: body.canonicalization(),
        });
        let signed =
            crate::SignedOutputEvent::from_parts(changed, *old.signature(), *old.public_key())
                .unwrap();
        let forged = crate::OutputEventEnvelope::new(signed, payload).unwrap();
        let mut verifier = StreamVerifier::new(request.clone(), key.public_key(), 65536).unwrap();
        assert!(verifier.push(forged).is_err());
        for kind in [TERMINAL, ARTIFACT_CHUNK] {
            let mut builder = OutputTranscriptBuilder::new(
                scheme_id(Operation::Invoke, request.assurance),
                request.input_commitment().unwrap(),
                &key,
                canonicalization(),
            );
            builder.push(FAILURE, events[0].payload()).unwrap();
            builder.push(kind, vec![]).unwrap();
            let continued = builder.finish().unwrap().0;
            let mut verifier =
                StreamVerifier::new(request.clone(), key.public_key(), 65536).unwrap();
            verifier.push(continued[0].clone()).unwrap();
            assert!(verifier.push(continued[1].clone()).is_err());
        }
    }

    #[test]
    fn malformed_failure_is_rejected() {
        let key = ProducerSigningKey::from_secret_bytes([8; 32]).unwrap();
        let request = request(&key);
        let mut builder = OutputTranscriptBuilder::new(
            scheme_id(Operation::Invoke, request.assurance),
            request.input_commitment().unwrap(),
            &key,
            canonicalization(),
        );
        let bad = builder
            .push_envelope(FAILURE, encode(&(FAILURE, "unknown-reason")).unwrap())
            .unwrap();
        let mut verifier = StreamVerifier::new(request, key.public_key(), 65536).unwrap();
        assert!(verifier.push(bad).is_err());
    }

    #[test]
    fn requested_runner_is_enforced_independently_of_valid_signatures() {
        let key = ProducerSigningKey::from_secret_bytes([8; 32]).unwrap();
        let mut request = request(&key);
        request.runner_public_key = ProducerSigningKey::from_secret_bytes([9; 32])
            .unwrap()
            .public_key();
        assert!(OutputStream::new(&request, &key, 65536).is_err());
        let empty = InvocationOutput {
            outcome: Outcome::Succeeded,
            artifacts: vec![],
            metadata: JsonBytes(vec![]),
        };
        let mut builder = OutputTranscriptBuilder::new(
            scheme_id(Operation::Invoke, request.assurance),
            request.input_commitment().unwrap(),
            &key,
            canonicalization(),
        );
        builder
            .push(
                TERMINAL,
                encode(&(TERMINAL, empty.terminal().unwrap())).unwrap(),
            )
            .unwrap();
        let events = builder.finish().unwrap().0;
        crate::verify_output_event_envelopes(
            scheme_id(Operation::Invoke, request.assurance),
            request.input_commitment().unwrap(),
            &key.public_key(),
            &events,
        )
        .unwrap();
        assert!(StreamVerifier::new(request, key.public_key(), 65536).is_err());
    }
}

use axum::http::{HeaderName, HeaderValue};
use hellas_adaptors::{Provenance, StopReason, Usage};
use hellas_rpc::protocol::invocation::compute::StopReason as RuntimeStopReason;
use hellas_rpc::provenance::{
    ExecutionProvenance, MAX_INLINE_TRANSCRIPT_BYTES, TRANSCRIPT_DIGEST_KEY, TRANSCRIPT_KEY,
    encode_hex, encode_public_key,
};

/// How a completed job's signed transcript reaches the HTTP caller: the
/// base64 canonical bytes while they fit [`MAX_INLINE_TRANSCRIPT_BYTES`],
/// otherwise the lowercase hex SHA-256 of those bytes. A digest means the
/// transcript is not delivered: it only lets a caller who obtains the
/// canonical bytes out of band verify them, and the gateway neither retains
/// nor serves a copy. One rule for the raw route's evidence header and the
/// translated route's `hellas` object.
pub(crate) enum TranscriptEvidence {
    Inline(String),
    Digest(String),
}

impl TranscriptEvidence {
    pub(crate) fn of(transcript: &[u8]) -> Self {
        use base64::Engine as _;
        use sha2::Digest as _;
        if transcript.len().div_ceil(3) * 4 <= MAX_INLINE_TRANSCRIPT_BYTES {
            Self::Inline(base64::engine::general_purpose::STANDARD.encode(transcript))
        } else {
            let mut digest = [0_u8; 32];
            digest.copy_from_slice(&sha2::Sha256::digest(transcript));
            Self::Digest(encode_hex(&digest))
        }
    }
}

/// The evidence header for a completed job's signed transcript, by
/// [`TranscriptEvidence`].
pub(crate) fn transcript_header(transcript: &[u8]) -> (HeaderName, HeaderValue) {
    match TranscriptEvidence::of(transcript) {
        TranscriptEvidence::Inline(encoded) => (
            HeaderName::from_static(TRANSCRIPT_KEY),
            HeaderValue::from_str(&encoded).expect("base64 is always a valid header value"),
        ),
        TranscriptEvidence::Digest(digest) => (
            HeaderName::from_static(TRANSCRIPT_DIGEST_KEY),
            HeaderValue::from_str(&digest).expect("hex is always a valid header value"),
        ),
    }
}

pub(crate) fn json_response(
    status: axum::http::StatusCode,
    mut body: serde_json::Value,
    accepted: Option<&ExecutionProvenance>,
    transcript: Option<&[u8]>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if let Some(transcript) = transcript {
        body["hellas"] = serde_json::to_value(completed_provenance(accepted, transcript))
            .expect("provenance serializes");
    }
    (status, axum::Json(body)).into_response()
}

/// The provenance of a completed job: its accepted identity, if the source
/// reported one, and its signed transcript as [`TranscriptEvidence`] gives
/// it: `transcript` inline, or `transcript_digest`.
pub(crate) fn completed_provenance(
    accepted: Option<&ExecutionProvenance>,
    transcript: &[u8],
) -> Provenance {
    let (transcript, transcript_digest) = match TranscriptEvidence::of(transcript) {
        TranscriptEvidence::Inline(encoded) => (Some(encoded), None),
        TranscriptEvidence::Digest(digest) => (None, Some(digest)),
    };
    Provenance {
        transcript,
        transcript_digest,
        ..accepted.map(provenance_from_execution).unwrap_or_default()
    }
}

/// The accepted job's identity, as the `hellas` object renders it.
pub(crate) fn provenance_from_execution(provenance: &ExecutionProvenance) -> Provenance {
    Provenance {
        commitment: Some(encode_hex(&provenance.commitment_id)),
        provider: Some(encode_public_key(&provenance.provider)),
        ..Provenance::default()
    }
}

pub(super) fn usage(input_tokens: u32, output_tokens: u64) -> Usage {
    let input = u64::from(input_tokens);
    Usage {
        input_tokens: Some(input),
        output_tokens: Some(output_tokens),
        total_tokens: Some(input.saturating_add(output_tokens)),
        cached_input_tokens: None,
    }
}

pub(super) fn stop_reason_from_runtime(stop_reason: RuntimeStopReason) -> StopReason {
    match stop_reason {
        RuntimeStopReason::Matched(_) => StopReason::EndOfText,
        RuntimeStopReason::MaxSteps => StopReason::MaxOutputTokens,
    }
}

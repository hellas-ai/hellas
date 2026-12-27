//! Bounded extraction shared by telemetry and quota settlement. Parsing never
//! changes forwarded bytes. Strict accounting requires a complete profile;
//! telemetry keeps cumulative maxima from partial, imperfect vendor streams.
use crate::HttpAdaptorVersion;
use crate::dialect::Dialect;
use crate::outcome::{Ending, Exchange, Reported, Tokens};
use crate::profile::Profile;
use serde_json::Value;
use std::{
    io::{self, Write},
    sync::Arc,
};

/// Decoded bytes a usage observer reads from one response: a compressed
/// response may decode to four times the HTTP response cap. A power of two,
/// since it also bounds a zstd frame window.
pub const MAX_DECODED_BYTES: usize = 4 * crate::http::MAX_HTTP_RESPONSE_BYTES as usize;
const _: () = assert!(MAX_DECODED_BYTES.is_power_of_two());
const MAX_PENDING_BYTES: usize = 512 * 1024;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Telemetry,
    Strict(Dialect),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UsageFault {
    #[error("usage is missing or incomplete")]
    Missing,
    #[error("usage is malformed")]
    Malformed,
    #[error("usage decode bound exceeded")]
    Bounds,
    #[error("unsupported content encoding")]
    Encoding,
    #[error("invalid compressed response")]
    Compression,
}
type Observer = Arc<dyn Fn(&Value) + Send + Sync>;
/// A complete usage report under a strict profile. `input` includes the
/// `cached` input the vendor served from its prompt cache, but not the input
/// it wrote to that cache (`cache_write`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrictUsage {
    pub input: u64,
    pub cached: Option<u64>,
    pub cache_write: Option<u64>,
    pub output: u64,
}
impl StrictUsage {
    /// The vendor's input count includes what it served from its prompt
    /// cache. A cached count larger than the input counts all of it uncached.
    pub fn tokens(self) -> Tokens {
        let cached = self
            .cached
            .filter(|cached| *cached <= self.input)
            .unwrap_or(0);
        Tokens {
            input: self.input - cached,
            cached,
            cache_write: self.cache_write.unwrap_or(0),
            output: self.output,
        }
    }
}
#[derive(Default)]
pub struct Usage {
    pub sse: bool,
    pub input: Option<u64>,
    pub output: Option<u64>,
    pub cached: Option<u64>,
    pub cache_write: Option<u64>,
    pub overflow: bool,
    mode: Mode,
    version: HttpAdaptorVersion,
    /// A non-SSE body, held whole until EOF.
    pending: Vec<u8>,
    frames: crate::sse::SseDecoder,
    decoded_bytes: usize,
    usage_chunks: usize,
    observed: Option<Tokens>,
    sentinel: bool,
    /// The vendor's terminal, and whether its profile bills it.
    terminal: Option<bool>,
    finished: bool,
    fault: Option<UsageFault>,
    observer: Option<Observer>,
    error_profile: Option<Dialect>,
    status: u16,
    vendor_error: Option<crate::profile::VendorError>,
}
impl Usage {
    pub fn new(mode: Mode) -> Self {
        Self::with_version(HttpAdaptorVersion::CURRENT, mode)
    }
    pub fn with_version(version: HttpAdaptorVersion, mode: Mode) -> Self {
        Self {
            mode,
            version,
            ..Default::default()
        }
    }
    pub fn observe(&mut self, observer: Option<Observer>) {
        self.observer = observer;
    }
    fn fail(&mut self, fault: UsageFault) {
        self.fault.get_or_insert(fault);
        self.overflow |= fault == UsageFault::Bounds;
        self.input = None;
        self.output = None;
        self.cached = None;
        self.cache_write = None;
        self.pending.clear();
        self.frames = Default::default();
    }
    pub fn push(&mut self, bytes: &[u8]) {
        if self.fault.is_some() {
            return;
        }
        if self.finished {
            self.fail(UsageFault::Malformed);
            return;
        }
        self.decoded_bytes = self.decoded_bytes.saturating_add(bytes.len());
        if self.decoded_bytes > MAX_DECODED_BYTES {
            self.fail(UsageFault::Bounds);
            return;
        }
        // Append in bounded pieces: a single hostile chunk must not transiently
        // allocate a second unbounded pending buffer before its limit is checked.
        for part in bytes.chunks(16 * 1024) {
            let events = if self.sse {
                self.frames.push(part)
            } else {
                self.pending.extend_from_slice(part);
                self.sse = [&b"event:"[..], b"data:", b"id:", b"retry:", b":"]
                    .iter()
                    .any(|prefix| self.pending.starts_with(prefix));
                if !self.sse {
                    continue;
                }
                let body = std::mem::take(&mut self.pending);
                self.frames.push(&body)
            };
            self.events(events);
            if self.fault.is_some() {
                return;
            }
            // JSON responses can use the full decode allowance; only an SSE
            // event has the stricter 512 KiB bound.
            if self.frames.buffered() > MAX_PENDING_BYTES {
                self.fail(UsageFault::Bounds);
                return;
            }
        }
    }
    fn events(&mut self, events: Vec<crate::sse::SseEvent>) {
        for event in events {
            if self.fault.is_some() {
                return;
            }
            // Every other field (`event`, `id`, `retry` and fields SSE does not
            // define) is transport metadata that cannot change billing.
            if !event.data.is_empty() {
                self.parse(&event.data);
            }
        }
    }
    pub fn finish(&mut self) {
        if self.finished {
            return;
        }
        if self.fault.is_none() {
            if self.sse {
                // Accept the final data frame without a trailing empty line,
                // but never infer a missing profile sentinel from EOF.
                let events = self.frames.finish();
                self.events(events);
            } else {
                let pending = std::mem::take(&mut self.pending);
                self.parse(&pending);
            }
        }
        self.finished = true;
    }
    pub fn strict_usage(&self) -> Result<StrictUsage, UsageFault> {
        if let Some(fault) = self.fault {
            return Err(fault);
        }
        if !(self.finished || (self.sse && self.sentinel))
            || self.usage_chunks != self.reports()
            || (self.sse && !self.sentinel)
        {
            return Err(UsageFault::Missing);
        }
        let mut input = self.input.ok_or(UsageFault::Missing)?;
        let mut cache_write = None;
        // Messages input counts exclude cache reads and writes; only
        // Messages reports writes.
        if self.mode == Mode::Strict(Dialect::AnthropicMessages) {
            input = input
                .checked_add(self.cached.unwrap_or(0))
                .ok_or(UsageFault::Malformed)?;
            cache_write = self.cache_write;
        }
        Ok(StrictUsage {
            input,
            cached: self.cached,
            cache_write,
            output: self.output.ok_or(UsageFault::Missing)?,
        })
    }
    /// What a finished strict response reported: its terminal and complete
    /// usage, or the complete reports before it was cut, or a fault.
    pub fn reported(&self) -> Reported {
        if self.fault.is_some() {
            return Reported::Invalid;
        }
        match self.terminal {
            Some(billable) => match self.strict_usage() {
                Ok(usage) => Reported::Terminal {
                    billable,
                    usage: usage.tokens(),
                },
                Err(_) => Reported::Invalid,
            },
            None => Reported::Cut(self.prefix()),
        }
    }
    /// The usage reports read before a cut, each complete and in order.
    fn prefix(&self) -> Option<Tokens> {
        if self.usage_chunks == 0 {
            return None;
        }
        let mut input = self.input?;
        let mut cache_write = None;
        if self.mode == Mode::Strict(Dialect::AnthropicMessages) {
            input = input.checked_add(self.cached.unwrap_or(0))?;
            cache_write = self.cache_write;
        }
        Some(
            StrictUsage {
                input,
                cached: self.cached,
                cache_write,
                output: self.output?,
            }
            .tokens(),
        )
    }
    /// Usage reports a strict response carries. A Messages stream reports at
    /// its start and again, final, at its end.
    fn reports(&self) -> usize {
        if self.sse && self.mode == Mode::Strict(Dialect::AnthropicMessages) {
            2
        } else {
            1
        }
    }
    fn parse(&mut self, bytes: &[u8]) {
        let strict = matches!(self.mode, Mode::Strict(_));
        let bytes = bytes.trim_ascii();
        // `[DONE]` ends a chat stream. Responses and Messages streams end on
        // their own terminal event; a Responses stream may still send it.
        if bytes == b"[DONE]" {
            if !matches!(
                self.mode,
                Mode::Strict(Dialect::OpenaiResponses | Dialect::AnthropicMessages)
            ) {
                self.sentinel = true;
                self.terminal.get_or_insert(true);
            }
            return;
        }
        // Frames after the end are read, but only usage there is refused.
        let after_end = self.sentinel;
        let value = if strict || self.error_profile.is_some() {
            crate::json::unique_json(bytes).ok()
        } else {
            serde_json::from_slice::<Value>(bytes).ok()
        };
        let Some(value) = value else {
            if strict {
                self.fail(UsageFault::Malformed);
            }
            return;
        };
        if !value.is_object() {
            if strict {
                self.fail(UsageFault::Malformed);
            }
            return;
        }
        if let Some(observer) = &self.observer {
            observer(&value);
        }
        let kind = value.get("type").and_then(Value::as_str);
        let responses_terminal = self.mode == Mode::Strict(Dialect::OpenaiResponses)
            && self.sse
            && matches!(
                kind,
                Some("response.completed" | "response.incomplete" | "response.failed")
            );
        // Under http-0.0.4, the first terminal decides billing. A second, even
        // without usage, contradicts it, so neither can be trusted. Under
        // legacy http-0.0.3, a second terminal without usage replaced
        // `self.terminal` while keeping the first terminal's counters.
        if self.version.rejects_duplicate_responses_terminal()
            && responses_terminal
            && self.terminal.is_some()
        {
            self.fail(UsageFault::Malformed);
            return;
        }
        if let Some(profile) = self.error_profile
            && bytes.len() <= MAX_ERROR_BYTES
            && let Some(code) = vendor_error(profile, self.sse, &value)
                .and_then(|e| crate::profile::error_code(profile, self.status, e))
        {
            self.vendor_error = self.vendor_error.max(Some(code));
        }
        // A whole JSON body is its own terminal; a failed Responses body is
        // not billed.
        if strict && !self.sse {
            self.terminal = Some(
                !(self.mode == Mode::Strict(Dialect::OpenaiResponses)
                    && value.get("status").and_then(Value::as_str) == Some("failed")),
            );
        }
        let usage = match self.mode {
            Mode::Telemetry => value
                .get("usage")
                .or_else(|| value.pointer("/message/usage"))
                .or_else(|| value.pointer("/response/usage")),
            Mode::Strict(Dialect::OpenaiChat) => value.get("usage"),
            Mode::Strict(_) if !self.sse => value.get("usage"),
            Mode::Strict(Dialect::OpenaiResponses) => {
                if responses_terminal {
                    // Usage counts only from the terminal event.
                    self.sentinel = true;
                    self.terminal = Some(kind != Some("response.failed"));
                    value.pointer("/response/usage")
                } else {
                    None
                }
            }
            Mode::Strict(Dialect::AnthropicMessages) => match kind {
                Some("message_start") if self.usage_chunks == 0 => value.pointer("/message/usage"),
                Some("message_delta") if self.usage_chunks == 1 => value.get("usage"),
                Some("message_start" | "message_delta") => {
                    self.fail(UsageFault::Malformed);
                    return;
                }
                Some("message_stop") => {
                    self.sentinel = true;
                    self.terminal = Some(true);
                    None
                }
                _ => None,
            },
        };
        let Some(usage) = usage.filter(|u| !u.is_null()) else {
            return;
        };
        if !usage.is_object() {
            if strict {
                self.fail(UsageFault::Malformed);
            }
            return;
        }
        self.usage_chunks += 1;
        if strict && (after_end || self.usage_chunks > self.reports()) {
            self.fail(UsageFault::Malformed);
            return;
        }
        let field = |name| usage.get(name);
        let detail = |path| usage.pointer(path);
        // A strict profile reads only its own fields. OpenAI counts cached
        // input inside its input; Messages counts it beside.
        let values = match self.mode {
            Mode::Strict(Dialect::OpenaiChat) => [
                field("prompt_tokens"),
                field("completion_tokens"),
                detail("/prompt_tokens_details/cached_tokens"),
                None,
            ],
            Mode::Strict(Dialect::OpenaiResponses) => [
                field("input_tokens"),
                field("output_tokens"),
                detail("/input_tokens_details/cached_tokens"),
                None,
            ],
            Mode::Strict(Dialect::AnthropicMessages) => [
                field("input_tokens"),
                field("output_tokens"),
                field("cache_read_input_tokens"),
                field("cache_creation_input_tokens"),
            ],
            _ => [
                field("prompt_tokens").or_else(|| field("input_tokens")),
                field("completion_tokens").or_else(|| field("output_tokens")),
                field("cache_read_input_tokens")
                    .or_else(|| detail("/prompt_tokens_details/cached_tokens"))
                    .or_else(|| detail("/input_tokens_details/cached_tokens")),
                field("cache_creation_input_tokens")
                    .or_else(|| detail("/input_tokens_details/cache_write_tokens"))
                    .or_else(|| detail("/prompt_tokens_details/cache_write_tokens")),
            ],
        };
        let mut bad = false;
        for (target, value) in [
            &mut self.input,
            &mut self.output,
            &mut self.cached,
            &mut self.cache_write,
        ]
        .into_iter()
        .zip(values)
        {
            if let Some(value) = value {
                if let Some(n) = value.as_u64() {
                    bad |= strict && target.is_some_and(|held| n < held);
                    *target = Some(target.unwrap_or_default().max(n));
                } else {
                    bad |= strict;
                }
            }
        }
        // Every report has its output count; a later Messages report may
        // leave its input count to the first.
        if strict && (values[1].is_none() || self.input.is_none()) {
            bad = true;
        }
        if bad {
            self.fail(UsageFault::Malformed);
        } else if strict {
            self.observed = self.prefix();
        }
    }
}
impl Write for Usage {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.push(bytes);
        if self.fault.is_some() {
            Err(io::Error::other("usage decode failed"))
        } else {
            Ok(bytes.len())
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Every decompressor writes through the same bounded parser, so compressed
/// output cannot bypass the decoded-byte or SSE-frame allowance.
pub enum UsageDecoder {
    Identity(Usage),
    #[cfg(feature = "compression")]
    Gzip(flate2::write::GzDecoder<Usage>),
    #[cfg(feature = "compression")]
    Deflate(flate2::write::ZlibDecoder<Usage>),
    #[cfg(feature = "compression")]
    Brotli(Box<brotli::DecompressorWriter<Usage>>),
    #[cfg(feature = "compression")]
    Zstd(zstd::stream::write::Decoder<'static, Usage>),
}
impl Default for UsageDecoder {
    fn default() -> Self {
        Self::Identity(Usage::default())
    }
}
impl std::ops::Deref for UsageDecoder {
    type Target = Usage;
    fn deref(&self) -> &Usage {
        match self {
            Self::Identity(u) => u,
            #[cfg(feature = "compression")]
            Self::Gzip(d) => d.get_ref(),
            #[cfg(feature = "compression")]
            Self::Deflate(d) => d.get_ref(),
            #[cfg(feature = "compression")]
            Self::Brotli(d) => d.get_ref(),
            #[cfg(feature = "compression")]
            Self::Zstd(d) => d.get_ref(),
        }
    }
}
impl UsageDecoder {
    pub fn new(mode: Mode, content_type: Option<&str>, encoding: Option<&str>) -> Self {
        Self::with_version(HttpAdaptorVersion::CURRENT, mode, content_type, encoding)
    }
    pub fn with_version(
        version: HttpAdaptorVersion,
        mode: Mode,
        content_type: Option<&str>,
        encoding: Option<&str>,
    ) -> Self {
        let mut usage = Usage::with_version(version, mode);
        usage.sse = content_type.is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/event-stream"))
        });
        Self::wrap(usage, encoding)
    }
    fn wrap(mut usage: Usage, encoding: Option<&str>) -> Self {
        match encoding
            .unwrap_or("identity")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "identity" => Self::Identity(usage),
            #[cfg(feature = "compression")]
            "gzip" => Self::Gzip(flate2::write::GzDecoder::new(usage)),
            #[cfg(feature = "compression")]
            "deflate" => Self::Deflate(flate2::write::ZlibDecoder::new(usage)),
            #[cfg(feature = "compression")]
            "br" => Self::Brotli(Box::new(brotli::DecompressorWriter::new(usage, 4096))),
            #[cfg(feature = "compression")]
            "zstd" => {
                // A frame window may not exceed the decoded-byte allowance, so
                // a hostile frame cannot allocate beyond what it may emit.
                let decoder = zstd::stream::raw::Decoder::new().and_then(|mut decoder| {
                    decoder
                        .set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(
                            MAX_DECODED_BYTES.trailing_zeros(),
                        ))
                        .map(|()| decoder)
                });
                match decoder {
                    Ok(decoder) => {
                        Self::Zstd(zstd::stream::write::Decoder::with_decoder(usage, decoder))
                    }
                    Err(_) => {
                        usage.fail(UsageFault::Compression);
                        Self::Identity(usage)
                    }
                }
            }
            _ => {
                usage.fail(UsageFault::Encoding);
                Self::Identity(usage)
            }
        }
    }
    pub fn observe(&mut self, observer: Option<Observer>) {
        match self {
            Self::Identity(u) => u.observe(observer),
            #[cfg(feature = "compression")]
            Self::Gzip(d) => d.get_mut().observe(observer),
            #[cfg(feature = "compression")]
            Self::Deflate(d) => d.get_mut().observe(observer),
            #[cfg(feature = "compression")]
            Self::Brotli(d) => d.get_mut().observe(observer),
            #[cfg(feature = "compression")]
            Self::Zstd(d) => d.get_mut().observe(observer),
        }
    }
    pub fn content(&mut self, status: u16, value: Option<&str>, encoding: Option<&str>) {
        let mut usage = match std::mem::take(self) {
            Self::Identity(usage) => usage,
            #[cfg(feature = "compression")]
            _ => {
                let mut usage = Usage::default();
                usage.fail(UsageFault::Malformed);
                *self = Self::Identity(usage);
                return;
            }
        };
        usage.status = status;
        usage.sse = value.is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/event-stream"))
        });
        *self = Self::wrap(usage, encoding);
    }
    pub fn push(&mut self, bytes: &[u8]) {
        if self.fault.is_some() {
            return;
        }
        let result = match self {
            Self::Identity(u) => u.write_all(bytes),
            #[cfg(feature = "compression")]
            Self::Gzip(d) => d.write_all(bytes),
            #[cfg(feature = "compression")]
            Self::Deflate(d) => d.write_all(bytes),
            #[cfg(feature = "compression")]
            Self::Brotli(d) => d.write_all(bytes),
            #[cfg(feature = "compression")]
            Self::Zstd(d) => d.write_all(bytes),
        };
        if result.is_err() {
            self.invalidate(UsageFault::Compression);
        }
    }
    fn usage_mut(&mut self) -> &mut Usage {
        match self {
            Self::Identity(u) => u,
            #[cfg(feature = "compression")]
            Self::Gzip(d) => d.get_mut(),
            #[cfg(feature = "compression")]
            Self::Deflate(d) => d.get_mut(),
            #[cfg(feature = "compression")]
            Self::Brotli(d) => d.get_mut(),
            #[cfg(feature = "compression")]
            Self::Zstd(d) => d.get_mut(),
        }
    }
    /// A decode failure invalidates usage, never the evidence already read:
    /// a vendor error and the complete usage reports before it stay.
    fn invalidate(&mut self, fault: UsageFault) {
        // Do not attempt to finish a malformed compression stream. `fail`
        // keeps a prior fault, so a bounds failure is not downgraded.
        let mut usage = std::mem::take(self.usage_mut());
        usage.fail(fault);
        *self = Self::Identity(usage);
    }
    pub fn finish(&mut self) {
        let complete = match self {
            Self::Identity(_) => true,
            #[cfg(feature = "compression")]
            Self::Brotli(_) => true,
            #[cfg(feature = "compression")]
            Self::Gzip(d) => d.try_finish().is_ok(),
            #[cfg(feature = "compression")]
            Self::Deflate(d) => d.try_finish().is_ok(),
            #[cfg(feature = "compression")]
            Self::Zstd(d) => d.do_finish().is_ok(),
        };
        let mut usage = match std::mem::take(self) {
            #[cfg(feature = "compression")]
            Self::Brotli(d) => d.into_inner().unwrap_or_else(|mut u| {
                u.fail(UsageFault::Compression);
                u
            }),
            mut decoder => std::mem::take(decoder.usage_mut()),
        };
        if !complete {
            usage.fail(UsageFault::Compression);
        }
        usage.finish();
        *self = Self::Identity(usage);
    }
}

/// Decode a request body under the same bound for routing and grant checks:
/// a decoded body may be as large as the Fetch request ceiling.
#[cfg(feature = "compression")]
pub fn decode_request_body<'a>(
    encoding: Option<&str>,
    body: &'a [u8],
) -> Result<std::borrow::Cow<'a, [u8]>, &'static str> {
    use std::{borrow::Cow, io::Read};
    const LIMIT: usize = crate::http::MAX_FETCH_REQUEST_BODY_BYTES;
    let decode = |reader: &mut dyn Read| {
        hellas_private::read_bounded(reader, LIMIT).map_err(|error| {
            if error
                .get_ref()
                .is_some_and(|error| error.is::<hellas_private::ReadLimit>())
            {
                "decoded request body exceeds limit"
            } else {
                "invalid compressed request body"
            }
        })
    };
    let encoding = encoding.map(|value| value.trim().to_ascii_lowercase());
    match encoding.as_deref() {
        None | Some("") | Some("identity") if body.len() <= LIMIT => Ok(Cow::Borrowed(body)),
        None | Some("") | Some("identity") => Err("decoded request body exceeds limit"),
        Some("gzip") => Ok(Cow::Owned(decode(&mut flate2::read::MultiGzDecoder::new(
            body,
        ))?)),
        Some("zstd") => {
            let mut decoder = zstd::stream::read::Decoder::new(body)
                .map_err(|_| "invalid compressed request body")?;
            decoder
                .window_log_max(23)
                .map_err(|_| "invalid compressed request body")?;
            Ok(Cow::Owned(decode(&mut decoder)?))
        }
        _ => Err("unsupported request encoding for model routing"),
    }
}

/// Extract the exact, bounded model identifier from a parsed request.
pub fn request_model(value: &Value) -> Result<Option<&str>, &'static str> {
    match value.get("model") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(model)) if !model.is_empty() && model.len() <= 1024 => Ok(Some(model)),
        _ => Err("invalid model identifier"),
    }
}

/// The most of an error body read for its vendor code.
pub const MAX_ERROR_BYTES: usize = 64 * 1024;

/// Where a vendor's error sits in one JSON body, or one SSE frame when `sse`,
/// under the error dialect `profile`: a failed Responses event's
/// `response.error`, else `error` in a whole body, a stream's `error` event or
/// an untyped Chat frame. The classifier reads its code here, and a buyer's
/// gateway quotes its [`error_message`], so both read the same evidence.
pub fn vendor_error(profile: Dialect, sse: bool, value: &Value) -> Option<&Value> {
    let kind = value.get("type").and_then(Value::as_str);
    if profile == Dialect::OpenaiResponses && kind == Some("response.failed") {
        value.pointer("/response/error")
    } else if !sse || kind == Some("error") || (profile == Dialect::OpenaiChat && kind.is_none()) {
        value.get("error")
    } else {
        None
    }
}

/// The vendor's own words in a [`vendor_error`]: the error itself when it is
/// text (`{"error": "..."}`), else its `message`.
pub fn error_message(error: &Value) -> Option<&str> {
    error
        .as_str()
        .or_else(|| error.get("message").and_then(Value::as_str))
}

/// The vendor's message in a refused response body under the error dialect
/// `profile`, read as the classifier reads its code: each value at most
/// [`MAX_ERROR_BYTES`], the first error that has a message.
pub fn refusal_message(profile: Dialect, sse: bool, body: &[u8]) -> Option<String> {
    let quoted = |bytes: &[u8]| {
        let bytes = bytes.trim_ascii();
        if bytes.len() > MAX_ERROR_BYTES {
            return None;
        }
        let value = crate::json::unique_json(bytes).ok()?;
        vendor_error(profile, sse, &value)
            .and_then(error_message)
            .map(str::to_owned)
    };
    if !sse {
        return quoted(body);
    }
    let mut frames = crate::sse::SseDecoder::default();
    let mut events = frames.push(body);
    events.extend(frames.finish());
    events.iter().find_map(|event| quoted(&event.data))
}

/// Reads a signed exchange under its operation's profile into the facts the
/// outcome classifier takes.
pub struct ClassifiedExchange {
    pub outcome: crate::outcome::Outcome,
    pub status: Option<u16>,
    pub retry_after: Option<String>,
}

pub struct ExchangeReader {
    dialect: Option<Dialect>,
    status: Option<u16>,
    retry_after: Option<u64>,
    usage: Usage,
    /// A body in an encoding other than identity, left unread.
    encoded: bool,
    malformed: bool,
}
impl ExchangeReader {
    /// A reader that never decodes a body: a profile operation requests the
    /// identity encoding, and every endpoint must read the same evidence
    /// whatever codecs it was built with. Uses [`HttpAdaptorVersion::CURRENT`].
    pub fn new(profile: Option<&Profile>) -> Self {
        Self::for_version(HttpAdaptorVersion::CURRENT, profile)
    }
    /// A reader bound to a specific negotiated [`HttpAdaptorVersion`].
    pub fn for_version(version: HttpAdaptorVersion, profile: Option<&Profile>) -> Self {
        let dialect = profile.and_then(Profile::dialect);
        let mut usage = Usage::with_version(version, dialect.map_or(Mode::Telemetry, Mode::Strict));
        usage.error_profile = profile.map(Profile::error_dialect);
        Self {
            dialect,
            status: None,
            retry_after: None,
            usage,
            encoded: false,
            malformed: false,
        }
    }
    /// Verify a signed exchange under [`HttpAdaptorVersion::CURRENT`].
    ///
    /// Settlement verifiers that can replay jobs negotiated under an earlier
    /// contract version should call [`Self::verified_for`] with the contract's
    /// parsed adaptor version.
    pub fn verified<E>(
        profile: Option<&Profile>,
        credentialed: bool,
        events: impl Iterator<Item = Result<crate::http::HttpResponseEvent, E>>,
        ending: Ending,
    ) -> Option<ClassifiedExchange> {
        Self::verified_for(
            HttpAdaptorVersion::CURRENT,
            profile,
            credentialed,
            events,
            ending,
        )
    }
    /// Verify a signed exchange under an explicit negotiated
    /// [`HttpAdaptorVersion`].
    pub fn verified_for<E>(
        version: HttpAdaptorVersion,
        profile: Option<&Profile>,
        credentialed: bool,
        events: impl Iterator<Item = Result<crate::http::HttpResponseEvent, E>>,
        ending: Ending,
    ) -> Option<ClassifiedExchange> {
        use crate::http::HttpResponseEvent;
        let mut reader = Self::for_version(version, profile);
        let mut retry_after = None;
        for event in events {
            match event.ok()? {
                HttpResponseEvent::Head {
                    status, headers, ..
                } => {
                    let mut values = headers.iter().filter(|(n, _)| n == "retry-after");
                    retry_after = values
                        .next()
                        .filter(|_| values.next().is_none())
                        .map(|(_, v)| v.clone());
                    reader.head(status, &headers);
                }
                HttpResponseEvent::Body { base64 } => {
                    reader.body(&crate::http::decode_base64(&base64).ok()?)
                }
            }
        }
        let (facts, observed) = reader.finish_observed(ending);
        let mut outcome = crate::outcome::classify(&facts);
        outcome.observed = observed.or(outcome.observed);
        if !credentialed {
            outcome.health = None;
        }
        Some(ClassifiedExchange {
            outcome,
            status: facts.status,
            retry_after,
        })
    }
    pub fn head(&mut self, status: u16, headers: &[(String, String)]) {
        if self.status.is_some() {
            self.malformed = true;
            return;
        }
        self.status = Some(status);
        let one = |key: &str| -> Option<Option<&str>> {
            let mut values = headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.as_str());
            let value = values.next();
            values.next().is_none().then_some(value)
        };
        self.retry_after = one("retry-after")
            .flatten()
            .and_then(|value| value.trim().parse().ok());
        let Some(kind) = one("content-type") else {
            self.malformed = true;
            return;
        };
        // A duplicated or listed encoding is not identity.
        let identity = one("content-encoding").is_some_and(|encoding| {
            encoding
                .is_none_or(|e| matches!(e.trim().to_ascii_lowercase().as_str(), "" | "identity"))
        });
        if !identity {
            self.encoded = true;
            self.usage.fail(UsageFault::Encoding);
            return;
        }
        self.usage.status = status;
        self.usage.sse = kind.is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/event-stream"))
        });
    }
    pub fn body(&mut self, bytes: &[u8]) {
        let Some(_) = self.status else {
            self.malformed = true;
            return;
        };
        if !self.encoded {
            self.usage.push(bytes);
        }
    }
    pub fn finish(self, ending: Ending) -> Exchange {
        self.finish_observed(ending).0
    }
    fn finish_observed(mut self, ending: Ending) -> (Exchange, Option<Tokens>) {
        let prior = self.usage.observed;
        // A cut can leave an unfinished JSON line after complete, ordered
        // usage reports. Only EOF closes it.
        if ending == Ending::Complete {
            self.usage.finish();
        }
        (
            Exchange {
                metered: self.dialect.is_some(),
                status: self.status,
                retry_after: self.retry_after,
                ending,
                // Only a profile reads the body for evidence.
                encoded: self.encoded && self.usage.error_profile.is_some(),
                vendor_error: self.usage.vendor_error,
                usage: if self.malformed {
                    Reported::Invalid
                } else {
                    self.usage.reported()
                },
            },
            self.usage.observed.or(prior),
        )
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    use crate::outcome::{Payment, classify};
    use flate2::{Compression, write::GzEncoder};

    fn read(
        profile: &Profile,
        status: u16,
        encoding: &str,
        body: &[u8],
    ) -> crate::outcome::Outcome {
        let mut reader = ExchangeReader::new(Some(profile));
        reader.head(
            status,
            &[
                ("content-type".into(), "application/json".into()),
                ("content-encoding".into(), encoding.into()),
            ],
        );
        reader.body(body);
        classify(&reader.finish(Ending::Complete))
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(bytes).unwrap();
        gzip.finish().unwrap()
    }

    /// A compressed metered body is never read, so its usage is invalid.
    #[test]
    fn a_compressed_metered_body_pays_nothing() {
        let profile = Profile::OpenaiChatV1 {
            max_output_tokens: 8,
        };
        let json = br#"{"usage":{"prompt_tokens":7,"completion_tokens":3}}"#;
        assert_eq!(read(&profile, 200, "identity", json).row, 11);
        let outcome = read(&profile, 200, "gzip", &gzip(json));
        assert_eq!((outcome.row, outcome.payment), (13, Payment::Zero));
    }

    /// A compressed 400 cannot show whether it is the buyer's error or the
    /// seller's exhausted credit, so it pays nothing either way.
    #[test]
    fn a_compressed_credit_refusal_pays_nothing() {
        let profile = Profile::AnthropicMessagesV1 {
            max_output_tokens: 8,
        };
        let refusal = br#"{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."}}"#;
        assert_eq!(read(&profile, 400, "identity", refusal).row, 1);
        let outcome = read(&profile, 400, "gzip", &gzip(refusal));
        assert_eq!((outcome.row, outcome.payment), (10, Payment::Zero));
    }

    /// Two `content-encoding` headers, or one listing two codings, leave the
    /// body unread like any other non-identity encoding.
    #[test]
    fn an_ambiguous_encoding_leaves_a_refusal_unread() {
        let profile = Profile::AnthropicMessagesV1 {
            max_output_tokens: 8,
        };
        let refusal = br#"{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."}}"#;
        assert_eq!(read(&profile, 400, "identity", refusal).row, 1);
        let json = || ("content-type".to_owned(), "application/json".to_owned());
        let encoding = |value: &str| ("content-encoding".to_owned(), value.to_owned());
        for headers in [
            vec![json(), encoding("identity"), encoding("identity")],
            vec![json(), encoding("identity, identity")],
        ] {
            let mut reader = ExchangeReader::new(Some(&profile));
            reader.head(400, &headers);
            reader.body(refusal);
            let outcome = classify(&reader.finish(Ending::Complete));
            assert_eq!((outcome.row, outcome.payment), (10, Payment::Zero));
        }
    }
}

#[cfg(test)]
mod error_evidence_tests {
    use super::*;
    use crate::outcome::{Health, Payment, classify};
    use flate2::{Compression, write::GzEncoder};

    const REFUSAL: &[u8] = b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"invalid x-api-key\"}}\n\n";

    /// A buyer's gateway quotes a refusal from the evidence the classifier
    /// reads its code from, in every error shape the classifier knows: so
    /// the words the client sees and the outcome settled come from one place.
    #[test]
    fn a_refusal_is_quoted_from_the_evidence_the_classifier_reads() {
        let messages = Profile::AnthropicMessagesV1 {
            max_output_tokens: 8,
        };
        let chat = Profile::OpenaiChatV1 {
            max_output_tokens: 8,
        };
        let responses = Profile::OpenaiResponsesV1 {
            max_output_tokens: 8,
        };
        let failed = br#"data: {"type":"response.failed","response":{"status":"failed","error":{"code":"rate_limit_exceeded","message":"slow down"}}}

"#;
        let chat_frame = br#"data: {"error":{"code":"server_error","message":"try again"}}

"#;
        for (profile, status, sse, body, words, row) in [
            // An error that is text, as xAI sends it.
            (
                &responses,
                400,
                false,
                br#"{"code":"Client specified an invalid argument","error":"Could not decode the compaction blob."}"#.as_slice(),
                Some("Could not decode the compaction blob."),
                8,
            ),
            (
                &chat,
                429,
                false,
                br#"{"error":{"message":"quota","type":"insufficient_quota"}}"#.as_slice(),
                Some("quota"),
                1,
            ),
            (&messages, 401, true, REFUSAL, Some("invalid x-api-key"), 2),
            (&responses, 500, true, failed.as_slice(), Some("slow down"), 5),
            (&chat, 503, true, chat_frame.as_slice(), Some("try again"), 5),
            // No error where the classifier looks: nothing to quote.
            (&chat, 400, false, br#"{"message":"nope"}"#.as_slice(), None, 8),
        ] {
            let errors = profile.error_dialect();
            assert_eq!(
                refusal_message(errors, sse, body).as_deref(),
                words,
                "{profile:?} {status}"
            );
            let mut reader = ExchangeReader::new(Some(profile));
            let kind = if sse { "text/event-stream" } else { "application/json" };
            reader.head(status, &[("content-type".into(), kind.into())]);
            reader.body(body);
            assert_eq!(classify(&reader.finish(Ending::Complete)).row, row);
        }
    }

    #[test]
    fn anthropic_credit_refusal_requires_the_complete_status_type_and_message() {
        let message = "Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits.";
        for (status, kind, text, row) in [
            (400, "invalid_request_error", message, 1),
            (
                400,
                "invalid_request_error",
                "unexpected field: credit balance",
                8,
            ),
            (
                400,
                "invalid_request_error",
                "Your credit balance is too low",
                8,
            ),
            (400, "other_error", message, 8),
            (422, "invalid_request_error", message, 8),
        ] {
            let profile = Profile::AnthropicMessagesV1 {
                max_output_tokens: 8,
            };
            let mut reader = ExchangeReader::new(Some(&profile));
            reader.head(
                status,
                &[("content-type".into(), "application/json".into())],
            );
            reader.body(
                &serde_json::to_vec(
                    &serde_json::json!({"type":"error","error":{"type":kind, "message":text}}),
                )
                .unwrap(),
            );
            let outcome = classify(&reader.finish(Ending::Complete));
            assert_eq!(outcome.row, row);
            if row == 8 {
                assert_eq!(
                    (outcome.payment, outcome.quota, outcome.health),
                    (Payment::RequestFee, true, None)
                );
            }
        }
    }

    /// An unread gzip error body cannot show which error it is, so it pays
    /// zero like the identity one, without that error's health.
    #[test]
    fn listing_errors_pay_zero_for_identity_and_gzip() {
        for (profile, error) in [
            (
                Profile::OpenaiModelsListV1,
                br#"{"error":{"code":"insufficient_quota"}}"#.as_slice(),
            ),
            (
                Profile::AnthropicModelsListV1,
                br#"{"type":"error","error":{"type":"authentication_error"}}"#.as_slice(),
            ),
        ] {
            let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
            gzip.write_all(error).unwrap();
            let compressed = gzip.finish().unwrap();
            for (encoding, bytes) in [("identity", error), ("gzip", compressed.as_slice())] {
                let mut reader = ExchangeReader::new(Some(&profile));
                reader.head(
                    400,
                    &[
                        ("content-type".into(), "application/json".into()),
                        ("content-encoding".into(), encoding.into()),
                    ],
                );
                reader.body(bytes);
                let outcome = classify(&reader.finish(Ending::Complete));
                assert_eq!((outcome.payment, outcome.quota), (Payment::Zero, false));
                let health = match (encoding, profile.anthropic()) {
                    ("gzip", _) => Health::AccountModel { retry_after: None },
                    (_, true) => Health::SignIn,
                    (_, false) => Health::Account,
                };
                assert_eq!(outcome.health, Some(health));
            }
        }
    }

    #[test]
    fn incomplete_messages_frame_keeps_the_last_complete_usage() {
        let profile = Profile::AnthropicMessagesV1 {
            max_output_tokens: 99,
        };
        let prefix = b"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\ndata: {\"type\":\"message_delta\",\"usage\":";
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(prefix).unwrap();
        let mut compressed = gzip.finish().unwrap();
        compressed.truncate(compressed.len() - 5);
        for (encoding, bytes) in [
            ("gzip", compressed.as_slice()),
            ("identity", prefix.as_slice()),
        ] {
            let mut reader = ExchangeReader::new(Some(&profile));
            reader.head(
                200,
                &[
                    ("content-type".into(), "text/event-stream".into()),
                    ("content-encoding".into(), encoding.into()),
                ],
            );
            reader.body(bytes);
            let outcome = classify(&reader.finish(Ending::Failed));
            // A gzip body is never read, so it reports no usage.
            if encoding == "gzip" {
                assert_eq!((outcome.row, outcome.payment), (13, Payment::Zero));
                continue;
            }
            assert_eq!(outcome.row, 12);
            let usage = outcome.observed.unwrap();
            assert_eq!((usage.input, usage.output), (5, 1));
            assert_eq!(outcome.payment, Payment::Usage(usage));
        }
    }

    /// A complete credential refusal stays row 2 when later bytes fail to
    /// parse: the failure invalidates usage, not the refusal.
    #[test]
    fn a_later_parse_failure_keeps_a_parsed_credential_refusal() {
        let profile = Profile::AnthropicMessagesV1 {
            max_output_tokens: 99,
        };
        let mut malformed_tail = REFUSAL.to_vec();
        malformed_tail.extend_from_slice(b"data: {\"type\":\"message_delta\",\n\n");
        let mut reader = ExchangeReader::new(Some(&profile));
        reader.head(
            200,
            &[
                ("content-type".into(), "text/event-stream".into()),
                ("content-encoding".into(), "identity".into()),
            ],
        );
        reader.body(&malformed_tail);
        let exchange = reader.finish(Ending::Complete);
        assert_eq!(exchange.usage, Reported::Invalid);
        let outcome = classify(&exchange);
        assert_eq!(
            (outcome.row, outcome.payment, outcome.quota, outcome.health),
            (2, Payment::Zero, false, Some(Health::SignIn))
        );
    }

    #[test]
    fn signed_credential_event_precedes_status_and_later_cutoff() {
        let profile = Profile::OpenaiResponsesV1 {
            max_output_tokens: 99,
        };
        let event = b"data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"invalid_api_key\"},\"usage\":{\"input_tokens\":1,\"output_tokens\":2}}}\n\n";
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(event).unwrap();
        for (encoding, bytes) in [
            ("identity", event.to_vec()),
            ("gzip", gzip.finish().unwrap()),
        ] {
            for ending in [Ending::Complete, Ending::CallerLimit] {
                let mut reader = ExchangeReader::new(Some(&profile));
                reader.head(
                    200,
                    &[
                        ("content-type".into(), "text/event-stream".into()),
                        ("content-encoding".into(), encoding.into()),
                    ],
                );
                reader.body(&bytes);
                let outcome = classify(&reader.finish(ending));
                // A gzip body is never read: no refusal, no usage, no pay.
                let expected = if encoding == "gzip" {
                    (13, Payment::Zero, true, Some(Health::Fault))
                } else {
                    (2, Payment::Zero, false, Some(Health::SignIn))
                };
                assert_eq!(
                    (outcome.row, outcome.payment, outcome.quota, outcome.health),
                    expected
                );
            }
        }
    }
}

//! Fetch admission and its signed request events inside the common invocation.
use super::{bound, domain_is, encode, error};
use crate::FetchContract;
#[cfg(feature = "fetch")]
use crate::JsonBytes;
use crate::protocol::{
    fetch_contract::MAX_FETCH_ROUTE_COMPONENT_BYTES,
    value::{CanonicalDecodeError, CanonicalDecoder},
};
use serde::{Deserialize, Serialize};

/// Schema tag of the sealed-route body.
const SEALED_ROUTE_SCHEMA: &str = "hellas.work.fetch-route.sealed.v1";
/// Schema tag of the open-fetch body.
const OPEN_FETCH_SCHEMA: &str = "hellas.work.fetch-route.open.v1";

/// Canonical route policy. Its variable-length body is committed by digest in
/// the fixed-width `FetchPolicyV2` record and opened during input validation.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FetchRoutePolicy {
    /// Requires the signed request to use this service and method.
    SealedRoute {
        /// The signed `service` component, e.g. `openai`.
        service: String,
        /// The signed `method` component, e.g. `fetch`.
        method: String,
    },
    /// Caller-signed HTTPS URLs under the generic HTTP manifest. Host and
    /// required-pin constraints are checked before paid acceptance; the driver
    /// enforces normal certificate validation, DNS/address checks and no redirects.
    /// An empty host list permits any public host under the operator's egress policy.
    OpenFetch {
        /// Whether the driver must pin the upstream's SPKI.
        require_spki_pin: bool,
        /// Hosts the driver may egress to; empty means any public host.
        allowed_hosts: Vec<String>,
    },
}

impl FetchRoutePolicy {
    /// Checks the destination restrictions on an open HTTP route.
    pub fn check_destination(
        &self,
        request: &hellas_fetch::http::HttpFetchRequest,
    ) -> Result<(), CanonicalDecodeError> {
        if let Self::OpenFetch {
            require_spki_pin,
            allowed_hosts,
        } = self
        {
            let url = request.parsed_url().map_err(|e| error(e.to_string()))?;
            if (*require_spki_pin
                && request
                    .tls
                    .as_ref()
                    .is_none_or(|tls| tls.spki_sha256.is_empty()))
                || (!allowed_hosts.is_empty()
                    && !allowed_hosts
                        .iter()
                        .any(|host| Some(host.as_str()) == url.host_str()))
            {
                return Err(error("Fetch host or TLS pin is not admitted"));
            }
        }
        Ok(())
    }
    /// Builds a route with nonempty service and method components bounded by
    /// `MAX_FETCH_ROUTE_COMPONENT_BYTES`.
    pub fn sealed_route(
        service: impl Into<String>,
        method: impl Into<String>,
    ) -> Result<Self, RouteError> {
        let service = service.into();
        let method = method.into();
        if service.is_empty() {
            return Err(RouteError::EmptyService);
        }
        if method.is_empty() {
            return Err(RouteError::EmptyMethod);
        }
        if service.len() > MAX_FETCH_ROUTE_COMPONENT_BYTES {
            return Err(RouteError::RouteComponentLimit {
                field: "service",
                actual: service.len(),
            });
        }
        if method.len() > MAX_FETCH_ROUTE_COMPONENT_BYTES {
            return Err(RouteError::RouteComponentLimit {
                field: "method",
                actual: method.len(),
            });
        }
        Ok(Self::SealedRoute { service, method })
    }

    /// Sorts and deduplicates the host allowlist before commitment. Admission checks
    /// exact hosts and required pins; the HTTPS driver checks certificates and addresses.
    #[must_use]
    pub fn open_fetch(require_spki_pin: bool, allowed_hosts: impl Into<Vec<String>>) -> Self {
        // Admission compares against Url::host_str, which is lowercase
        // punycode; normalize here so a host spelled with case or padding
        // can still match, and drop entries that never could.
        let mut allowed_hosts: Vec<String> = allowed_hosts
            .into()
            .into_iter()
            .map(|host| host.trim().to_ascii_lowercase())
            .filter(|host| !host.is_empty())
            .collect();
        allowed_hosts.sort_unstable();
        allowed_hosts.dedup();
        Self::OpenFetch {
            require_spki_pin,
            allowed_hosts,
        }
    }

    /// Canonical route encoding. The pin flag is encoded as integer 0 or 1.
    #[must_use]
    pub fn canonical_body_bytes(&self) -> Vec<u8> {
        let mut encoder = crate::DagCborEncoder::new();
        match self {
            Self::SealedRoute { service, method } => {
                encoder.array(3);
                encoder.str(SEALED_ROUTE_SCHEMA);
                encoder.str(service);
                encoder.str(method);
            }
            Self::OpenFetch {
                require_spki_pin,
                allowed_hosts,
            } => {
                encoder.array(3);
                encoder.str(OPEN_FETCH_SCHEMA);
                encoder.u64(u64::from(*require_spki_pin));
                encoder.array(allowed_hosts.len() as u64);
                for host in allowed_hosts {
                    encoder.str(host);
                }
            }
        }
        encoder.into_bytes()
    }

    /// Rejects unknown schemas, invalid components, noncanonical encodings and
    /// trailing bytes. Re-encoding must reproduce the input.
    pub fn from_canonical_body_bytes(bytes: &[u8]) -> Result<Self, CanonicalDecodeError> {
        let mut decoder = CanonicalDecoder::new(bytes);
        let len = decoder.array_len()?;
        let policy = match decoder.str()? {
            SEALED_ROUTE_SCHEMA => {
                if len != 3 {
                    return Err(CanonicalDecodeError::new(format!(
                        "{SEALED_ROUTE_SCHEMA} expected array length 3, got {len}"
                    )));
                }
                let service = decoder.str()?.to_string();
                let method = decoder.str()?.to_string();
                Self::sealed_route(service, method)
                    .map_err(|error| CanonicalDecodeError::new(error.to_string()))?
            }
            OPEN_FETCH_SCHEMA => {
                if len != 3 {
                    return Err(CanonicalDecodeError::new(format!(
                        "{OPEN_FETCH_SCHEMA} expected array length 3, got {len}"
                    )));
                }
                let require_spki_pin = match decoder.u64()? {
                    0 => false,
                    1 => true,
                    other => {
                        return Err(CanonicalDecodeError::new(format!(
                            "require_spki_pin must be 0 or 1, got {other}"
                        )));
                    }
                };
                let hosts = decoder.array_len()?;
                let mut allowed_hosts = Vec::with_capacity(hosts);
                for _ in 0..hosts {
                    allowed_hosts.push(decoder.str()?.to_string());
                }
                Self::open_fetch(require_spki_pin, allowed_hosts)
            }
            other => {
                return Err(CanonicalDecodeError::new(format!(
                    "unexpected fetch route schema tag {other:?}"
                )));
            }
        };
        decoder.finish()?;
        if policy.canonical_body_bytes() != bytes {
            return Err(CanonicalDecodeError::new(
                "fetch route policy is not in canonical DAG-CBOR form",
            ));
        }
        Ok(policy)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RouteError {
    #[error("fetch service is empty")]
    EmptyService,
    #[error("fetch method is empty")]
    EmptyMethod,
    #[error("fetch route {field} is {actual} bytes, over its bound")]
    RouteComponentLimit { field: &'static str, actual: usize },
}

/// Maximum signed envelopes in one successful Fetch output transcript,
/// including its terminal envelope.
///
/// Each envelope has its own wire frame; this bound limits retained state and
/// transcript verification work rather than the size of a terminal frame.
pub const MAX_FETCH_OUTPUT_EVENTS: usize = 32_768;

/// Maximum cumulative payload bytes across all signed Fetch output envelopes,
/// including the terminal payload.
pub const MAX_FETCH_OUTPUT_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

// Encoded DAG-CBOR sizes for a head with MAX_HTTP_RESPONSE_HEADERS empty pairs, an
// empty body event and the HTTP success terminal. The codec test pins them.
pub(crate) const HTTP_HEAD_BYTES: u64 = 476;
pub(crate) const HTTP_BODY_BYTES: u64 = 61;
pub(crate) const HTTP_TERMINAL_BYTES: u64 = 68;

pub(crate) fn http_event_bytes(raw: u32, events: u32) -> u64 {
    let bodies = raw.min(events.saturating_sub(2));
    // Each body may need its own base64 padding and a wider CBOR string length.
    HTTP_HEAD_BYTES
        + 2 * hellas_fetch::http::MAX_HTTP_HEADERS_BYTES as u64
        + 4 * u64::from(raw).div_ceil(3)
        + u64::from(bodies) * (HTTP_BODY_BYTES + 8)
}

/// Fetch-specific bounds; upload, output bytes and execution time belong to the
/// common invocation limits signed by the provider's owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchLimits {
    pub max_request_body_bytes: u32,
    pub max_output_events: u32,
    pub max_spool_bytes: u64,
    pub max_encoded_result_frame: u32,
    pub max_encoded_prepared_input: u32,
}
impl FetchLimits {
    pub(super) fn admits_http_response(&self, raw: u32, output_bytes: u64) -> bool {
        let events = self.max_output_events.min(MAX_FETCH_OUTPUT_EVENTS as u32);
        events >= 3
            && http_event_bytes(raw, events) + HTTP_TERMINAL_BYTES
                <= output_bytes.min(MAX_FETCH_OUTPUT_PAYLOAD_BYTES as u64)
    }

    /// Largest raw HTTP body deliverable with these event and payload limits.
    pub fn http_response_cap(&self, output_bytes: u64) -> u32 {
        let (mut low, mut high) = (0, hellas_fetch::http::MAX_HTTP_RESPONSE_BYTES);
        while low < high {
            let cap = low + (high - low).div_ceil(2);
            if self.admits_http_response(cap, output_bytes) {
                low = cap;
            } else {
                high = cap - 1;
            }
        }
        low
    }

    pub fn validate(&self) -> Result<(), CanonicalDecodeError> {
        if self.max_request_body_bytes == 0
            || self.max_output_events == 0
            || self.max_spool_bytes == 0
            || self.max_encoded_result_frame == 0
            || self.max_encoded_prepared_input == 0
        {
            return Err(error("Fetch resource bounds must be positive"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchAdmission {
    pub contract: FetchContract,
    pub route: FetchRoutePolicy,
    pub limits: FetchLimits,
    /// The owner-approved resource a paid offer is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<Box<SharedResource>>,
}

/// A resource's identity and signed terms. A grant and a paid offer carry
/// the same terms, so a buyer is held to the same operations as a friend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedResource {
    #[serde(with = "resource_id")]
    pub resource: hellas_auth::authority::ResourceId,
    pub terms: hellas_fetch::HttpResource,
}

/// Immutable reference into the accepted invocation policy. Model identities
/// are digests so an open catalogue never journals buyer-supplied text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchSelection {
    pub terms: crate::ContentId,
    pub input: crate::ContentId,
    pub admission: usize,
    pub product: FetchProduct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FetchProduct {
    Generic,
    Resource {
        operation: usize,
        model: Option<crate::ContentId>,
        output_cap: u64,
        request_bytes: u64,
    },
}

/// Credential authority obtained from the signed resource before dispatch.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CredentialSelection {
    pub resource: hellas_auth::authority::ResourceId,
    pub operation: usize,
    pub replace: Vec<String>,
    pub private: Vec<String>,
    pub response_headers: Vec<String>,
}

impl FetchSelection {
    /// Recover precisely the private header authority carried to the HTTP sender.
    pub fn dispatch<'a>(
        &self,
        policy: &'a super::InvocationPolicy,
    ) -> Result<(&'a FetchAdmission, Option<CredentialSelection>), CanonicalDecodeError> {
        let (admission, op) = self.resolve(policy)?;
        let credentials = match (self.product, admission.resource.as_ref(), op) {
            (FetchProduct::Generic, None, None) => None,
            (FetchProduct::Resource { operation, .. }, Some(resource), Some(op)) => {
                Some(CredentialSelection {
                    resource: resource.resource,
                    operation,
                    replace: op.replace.clone(),
                    private: resource.terms.private_headers(),
                    response_headers: op.response_headers.clone(),
                })
            }
            _ => return Err(error("inconsistent Fetch product")),
        };
        Ok((admission, credentials))
    }
    pub fn commitment(self) -> Result<hellas_auth::Digest, CanonicalDecodeError> {
        Ok(hellas_auth::hash_tuple(
            "hellas.work.fetch-selection.v1",
            &[&encode(&self)?],
        ))
    }

    pub fn resolve<'a>(
        &self,
        policy: &'a super::InvocationPolicy,
    ) -> Result<
        (
            &'a FetchAdmission,
            Option<&'a hellas_fetch::resource::Operation>,
        ),
        CanonicalDecodeError,
    > {
        if self.terms != crate::ContentId::hash(&policy.canonical_bytes()?) {
            return Err(error("selected Fetch policy digest mismatch"));
        }
        let Some(super::Admission::Fetch { admission }) = policy.admissions.get(self.admission)
        else {
            return Err(error("unknown Fetch admission"));
        };
        let op = match (self.product, &admission.resource) {
            (FetchProduct::Generic, None) => None,
            (FetchProduct::Resource { operation, .. }, Some(resource)) => Some(
                resource
                    .terms
                    .operations
                    .get(operation)
                    .ok_or_else(|| error("unknown Fetch operation"))?,
            ),
            _ => return Err(error("selected Fetch product differs from its terms")),
        };
        Ok((admission, op))
    }
    pub fn metered(self) -> Option<(u64, u64)> {
        match self.product {
            FetchProduct::Resource {
                output_cap,
                request_bytes,
                ..
            } if output_cap > 0 => Some((output_cap, request_bytes)),
            _ => None,
        }
    }
}

/// A signed Fetch request its admission accepted, and what it authorised.
#[cfg(feature = "fetch")]
#[derive(Clone, Debug)]
pub struct Admitted {
    pub input: crate::fetch::FetchInput,
    pub product: FetchProduct,
}

// One canonical spelling survives the internally tagged admission's serde buffer.
pub(crate) mod resource_id {
    use hellas_auth::authority::ResourceId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &ResourceId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(id)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ResourceId, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = hellas_auth::hex::parse_lower::<32>(&text).map_err(serde::de::Error::custom)?;
        Ok(ResourceId(hellas_auth::Digest::from_bytes(bytes)))
    }
}
impl FetchAdmission {
    pub fn validate(&self) -> Result<(), CanonicalDecodeError> {
        self.limits.validate()?;
        if let Some(resource) = &self.resource {
            if !matches!(self.route, FetchRoutePolicy::SealedRoute { .. }) {
                return Err(error("a shared resource requires a sealed route"));
            }
            resource
                .terms
                .validate()
                .map_err(|e| error(e.to_string()))?;
        }
        FetchRoutePolicy::from_canonical_body_bytes(&self.route.canonical_body_bytes())?;
        Ok(())
    }
}

const PARAMETERS_DOMAIN: &str = "hellas.invocation.fetch-parameters.v1";
pub const REQUEST_EVENTS: &str = "request.events";
pub const REQUEST_EVENTS_FORMAT: &str = "hellas.fetch.input-events.v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parameters {
    pub contract: FetchContract,
}
impl Parameters {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, CanonicalDecodeError> {
        encode(&(PARAMETERS_DOMAIN, self))
    }
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CanonicalDecodeError> {
        bound(
            bytes,
            crate::protocol::fetch_contract::MAX_FETCH_CONTRACT_BYTES + 1024,
        )?;
        let (domain, parameters): (String, Self) =
            crate::protocol::value::decode_canonical_dag_cbor(bytes)?;
        domain_is(&domain, PARAMETERS_DOMAIN)?;
        Ok(parameters)
    }
}

#[cfg(feature = "fetch")]
pub fn prepare(
    events: &[crate::InputEventEnvelope],
    contract: &FetchContract,
    runner_public_key: hellas_auth::PublicKey,
    application_policy: Vec<u8>,
    nonce: [u8; 32],
) -> Result<super::PreparedInvocation, CanonicalDecodeError> {
    let input = crate::fetch::verify_input_events(events).map_err(|e| error(e.to_string()))?;
    if input.retention != crate::Retention::Ephemeral {
        return Err(error("paid Fetch requires an ephemeral signed request"));
    }
    if input.execution_environment != contract.manifest_id() {
        return Err(error("Fetch request does not name its contract"));
    }
    let input_body = super::InvocationInput {
        parameters: JsonBytes(
            Parameters {
                contract: contract.clone(),
            }
            .canonical_bytes()?,
        ),
        artifacts: vec![super::Artifact::new(
            REQUEST_EVENTS,
            REQUEST_EVENTS_FORMAT,
            encode(&events)?,
        )],
    };
    let request = super::InvocationRequest {
        execution_environment: contract.manifest_id(),
        input: input_body.content_id()?,
        runner_public_key,
        assurance: input.assurance,
        retain: input.retention.should_retain(),
        nonce,
    };
    super::PreparedInvocation::new(
        request,
        &contract.manifest(),
        input_body,
        application_policy,
    )
}

#[cfg(feature = "fetch")]
pub fn validate_input(
    prepared: &super::PreparedInvocation,
    admission: &FetchAdmission,
    max_output_bytes: u64,
    caller: &hellas_auth::PublicKey,
) -> Result<Admitted, CanonicalDecodeError> {
    admission.validate()?;
    if prepared.canonical_bytes()?.len() > admission.limits.max_encoded_prepared_input as usize {
        return Err(error("Fetch prepared input exceeds limit"));
    }
    check_request(prepared, admission, max_output_bytes, caller)
}

/// The caller has validated the invocation, the admission and its size bound.
#[cfg(feature = "fetch")]
pub(super) fn check_request(
    prepared: &super::PreparedInvocation,
    admission: &FetchAdmission,
    max_output_bytes: u64,
    caller: &hellas_auth::PublicKey,
) -> Result<Admitted, CanonicalDecodeError> {
    let parameters = Parameters::from_canonical_bytes(prepared.input.parameters.as_bytes())?;
    if parameters.contract != admission.contract
        || parameters.contract.manifest_id() != prepared.request.execution_environment
    {
        return Err(error("Fetch contract does not match the admitted manifest"));
    }
    let [artifact] = prepared.input.artifacts.as_slice() else {
        return Err(error("Fetch requires exactly its signed request events"));
    };
    if artifact.name != REQUEST_EVENTS || artifact.format != REQUEST_EVENTS_FORMAT {
        return Err(error("Fetch request artifact has the wrong identity"));
    }
    let events: Vec<crate::InputEventEnvelope> =
        crate::protocol::value::decode_canonical_dag_cbor(artifact.bytes.as_bytes())?;
    let input = crate::fetch::verify_input_events(&events).map_err(|e| error(e.to_string()))?;
    if input.retention != crate::Retention::Ephemeral || prepared.request.retain {
        return Err(error("paid Fetch requires an ephemeral signed request"));
    }
    if input.caller_key != *caller
        || input.assurance != prepared.request.assurance
        || input.execution_environment != prepared.request.execution_environment
        || input.retention.should_retain() != prepared.request.retain
    {
        return Err(error("Fetch signed request differs from its invocation"));
    }
    if input.body.0.len() > admission.limits.max_request_body_bytes as usize {
        return Err(error("Fetch request body exceeds limit"));
    }
    if let FetchRoutePolicy::SealedRoute { service, method } = &admission.route
        && (input.service != *service || input.method != *method)
    {
        return Err(error("Fetch signed route is not admitted"));
    }
    let request = hellas_fetch::http::HttpFetchRequest::decode(input.body.as_bytes())
        .map_err(|e| error(e.to_string()))?;
    let product = match (input.target, &admission.resource) {
        (
            crate::fetch::FetchTarget::Resource {
                resource: id,
                operation,
            },
            Some(resource),
        ) if id == resource.resource => {
            let selected = resource.terms.select(&request)?;
            if operation != selected.operation {
                return Err(error("signed Fetch operation differs from its request"));
            }
            FetchProduct::Resource {
                operation: selected.operation,
                model: selected
                    .model
                    .as_ref()
                    .map(|m| crate::ContentId::hash(m.as_bytes())),
                output_cap: selected.output_cap,
                request_bytes: selected.request_bytes,
            }
        }
        (crate::fetch::FetchTarget::Generic, None) => FetchProduct::Generic,
        _ => return Err(error("signed Fetch product is not admitted")),
    };
    admission.route.check_destination(&request)?;
    if matches!(admission.route, FetchRoutePolicy::OpenFetch { .. })
        && !admission
            .limits
            .admits_http_response(request.max_response_bytes, max_output_bytes)
    {
        return Err(error("Fetch response bound exceeds deliverable output"));
    }
    Ok(Admitted { input, product })
}

pub const RESPONSE_EVENTS: &str = "response.events";
pub const RESPONSE_EVENTS_FORMAT: &str = "hellas.fetch.output-events.v1";
#[cfg(feature = "fetch")]
const OUTPUT_DOMAIN: &str = "hellas.invocation.fetch-output.v1";

/// Exact length-prefixed response.event bytes; transport chunks may split frames.
#[cfg(feature = "fetch")]
pub fn frame_event(payload: &[u8]) -> Result<Vec<u8>, CanonicalDecodeError> {
    crate::fetch::decode_fetch_event_payload(payload).map_err(|e| error(e.to_string()))?;
    let len =
        u32::try_from(payload.len()).map_err(|_| error("Fetch event exceeds its frame bound"))?;
    let mut bytes = Vec::with_capacity(payload.len() + 4);
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(bytes)
}
#[cfg(feature = "fetch")]
pub fn output(
    event_payloads: &[Vec<u8>],
    terminal_payload: &[u8],
) -> Result<super::output::InvocationOutput, CanonicalDecodeError> {
    crate::fetch::decode_fetch_terminal_payload(terminal_payload)
        .map_err(|e| error(e.to_string()))?;
    let mut bytes = Vec::new();
    for payload in event_payloads {
        bytes.extend_from_slice(&frame_event(payload)?);
    }
    Ok(super::output::InvocationOutput {
        outcome: super::output::Outcome::Succeeded,
        artifacts: vec![super::Artifact::new(
            RESPONSE_EVENTS,
            RESPONSE_EVENTS_FORMAT,
            bytes,
        )],
        metadata: JsonBytes(encode(&(
            OUTPUT_DOMAIN,
            JsonBytes(terminal_payload.to_vec()),
        ))?),
    })
}
#[cfg(feature = "fetch")]
pub fn decode_output(
    output: &super::output::InvocationOutput,
    provider: &hellas_auth::PublicKey,
) -> Result<crate::fetch::FetchOutput, CanonicalDecodeError> {
    if !output.is_success() {
        return Err(error("failed Fetch has no complete response"));
    }
    let events = response_frames(output)?
        .payloads
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect();
    let terminal = terminal_payload(output)?;
    crate::fetch::decode_fetch_terminal_payload(terminal.as_bytes())
        .map_err(|e| error(e.to_string()))?;
    Ok(crate::fetch::FetchOutput::from_authenticated_payloads(
        *provider, events, terminal.0,
    ))
}
#[cfg(feature = "fetch")]
fn terminal_payload(
    output: &super::output::InvocationOutput,
) -> Result<JsonBytes, CanonicalDecodeError> {
    let (domain, terminal): (String, JsonBytes) =
        crate::protocol::value::decode_canonical_dag_cbor(output.metadata.as_bytes())?;
    domain_is(&domain, OUTPUT_DOMAIN)?;
    Ok(terminal)
}

/// End mode of an authenticated HTTP exchange, including signed partial failures.
#[cfg(feature = "fetch")]
pub fn http_body_end(
    output: &super::output::InvocationOutput,
) -> Result<hellas_fetch::http::HttpBodyEnd, CanonicalDecodeError> {
    use hellas_fetch::http::HttpBodyEnd;
    if !output.is_success() {
        return Ok(HttpBodyEnd::Cut);
    }
    let terminal = terminal_payload(output)?;
    let crate::fetch::FetchTerminalPayload::Http { framing } =
        crate::fetch::decode_fetch_terminal_payload(terminal.as_bytes())
            .map_err(|e| error(e.to_string()))?
    else {
        return Err(error("missing HTTP body end mode"));
    };
    Ok(HttpBodyEnd::Complete(framing))
}
/// Complete event payloads from an authenticated output, with the partial final
/// frame still counted against a failed execution's byte and event bounds.
#[cfg(feature = "fetch")]
pub struct ResponseFrames<'a> {
    pub payloads: Vec<&'a [u8]>,
    count: usize,
    payload_bytes: u64,
}

#[cfg(feature = "fetch")]
pub fn response_frames(
    output: &super::output::InvocationOutput,
) -> Result<ResponseFrames<'_>, CanonicalDecodeError> {
    let mut frames = ResponseFrames {
        payloads: Vec::new(),
        count: 0,
        payload_bytes: 0,
    };
    let bytes = match output.artifacts.as_slice() {
        [] if !output.is_success() => return Ok(frames),
        [artifact]
            if artifact.name == RESPONSE_EVENTS && artifact.format == RESPONSE_EVENTS_FORMAT =>
        {
            artifact.bytes.as_bytes()
        }
        _ => return Err(error("Fetch response artifact identity mismatch")),
    };
    let mut remaining = bytes;
    while !remaining.is_empty() {
        frames.count += 1;
        if frames.count >= crate::fetch::MAX_FETCH_OUTPUT_EVENTS {
            return Err(error("Fetch response event bound exceeded"));
        }
        let Some((header, rest)) = remaining.split_first_chunk::<4>() else {
            if output.is_success() {
                return Err(error("truncated Fetch event length"));
            }
            break;
        };
        let len = u32::from_be_bytes(*header) as usize;
        frames.payload_bytes += len.min(rest.len()) as u64;
        if frames.payload_bytes > crate::fetch::MAX_FETCH_OUTPUT_PAYLOAD_BYTES as u64 {
            return Err(error("Fetch response payload bound exceeded"));
        }
        let Some((payload, next)) = rest.split_at_checked(len) else {
            if output.is_success() {
                return Err(error("truncated Fetch event body"));
            }
            break;
        };
        crate::fetch::decode_fetch_event_payload(payload).map_err(|e| error(e.to_string()))?;
        frames.payloads.push(payload);
        remaining = next;
    }
    Ok(frames)
}
/// The complete verified HTTP events of a success or a signed failure prefix.
#[cfg(feature = "fetch")]
pub fn http_events(
    output: &super::output::InvocationOutput,
) -> Result<
    impl Iterator<Item = Result<hellas_fetch::http::HttpResponseEvent, CanonicalDecodeError>>,
    CanonicalDecodeError,
> {
    Ok(response_frames(output)?
        .payloads
        .into_iter()
        .map(|payload| {
            match crate::fetch::decode_fetch_event_payload(payload)
                .map_err(|e| error(e.to_string()))?
            {
                crate::output::OutputEvent::Adaptor(crate::output::AdaptorEvent::Http(http)) => {
                    Ok(http)
                }
                _ => Err(error("non-HTTP event in a Fetch response")),
            }
        }))
}

#[cfg(feature = "fetch")]
pub fn ending(output: &super::output::InvocationOutput) -> hellas_fetch::outcome::Ending {
    use super::output::{FailureReason, Outcome};
    use hellas_fetch::outcome::Ending;
    match output.outcome {
        Outcome::Succeeded => Ending::Complete,
        Outcome::Failed(FailureReason::CallerLimit) => Ending::CallerLimit,
        Outcome::Failed(FailureReason::Unavailable) => Ending::Unreachable,
        Outcome::Failed(_) => Ending::Failed,
    }
}
#[cfg(feature = "fetch")]
pub fn validate_failed_output(
    prepared: &super::PreparedInvocation,
    admission: &FetchAdmission,
    response_headers: Option<&[String]>,
    max_output_bytes: u64,
    output: &super::output::InvocationOutput,
) -> Result<(), CanonicalDecodeError> {
    let frames = response_frames(output)?;
    if frames.count.saturating_add(1) > admission.limits.max_output_events as usize
        || frames.payload_bytes > max_output_bytes
    {
        return Err(error("failed Fetch prefix exceeds its output bounds"));
    }
    let private = admission
        .resource
        .as_ref()
        .map(|r| r.terms.private_headers())
        .unwrap_or_default();
    let request = signed_http_request(prepared)?;
    let cap = request.max_response_bytes as usize;
    let mut body_bytes = 0usize;
    let mut status_seen = None;
    for payload in frames.payloads {
        use crate::output::{AdaptorEvent, OutputEvent};
        use hellas_fetch::http::HttpResponseEvent;
        match crate::fetch::decode_fetch_event_payload(payload).map_err(|e| error(e.to_string()))? {
            OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Head {
                status,
                headers,
                ..
            })) if status_seen.is_none() && (200..600).contains(&status) => {
                hellas_fetch::http::check_attested_headers(
                    &request.method,
                    status,
                    &headers,
                    response_headers,
                    &private,
                )
                .map_err(|e| error(e.to_string()))?;
                status_seen = Some(status);
            }
            OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Body { base64 }))
                if status_seen.is_some_and(|status| {
                    !hellas_fetch::http::wire::null_body(&request.method, status)
                }) =>
            {
                let bytes =
                    hellas_fetch::http::decode_base64(&base64).map_err(|e| error(e.to_string()))?;
                body_bytes = body_bytes.saturating_add(bytes.len());
                if bytes.is_empty() || body_bytes > cap {
                    return Err(error("failed HTTP body outside signed size bounds"));
                }
            }
            _ => return Err(error("invalid failed HTTP prefix")),
        }
    }
    Ok(())
}
#[cfg(feature = "fetch")]
pub fn validate_output(
    prepared: &super::PreparedInvocation,
    admission: &FetchAdmission,
    response_headers: Option<&[String]>,
    max_output_bytes: u64,
    provider: &hellas_auth::PublicKey,
    output: &super::output::InvocationOutput,
) -> Result<(), CanonicalDecodeError> {
    let response = decode_output(output, provider)?;
    let (events, terminal) = response.output_event_payloads();
    let total = events
        .iter()
        .try_fold(terminal.len() as u64, |sum, payload| {
            sum.checked_add(payload.len() as u64)
        })
        .ok_or_else(|| error("Fetch output size overflow"))?;
    if events.len().saturating_add(1) > admission.limits.max_output_events as usize
        || total > max_output_bytes
        || total > crate::fetch::MAX_FETCH_OUTPUT_PAYLOAD_BYTES as u64
    {
        return Err(error("Fetch response exceeds its output bounds"));
    }
    let request = signed_http_request(prepared)?;
    let private = admission
        .resource
        .as_ref()
        .map(|r| r.terms.private_headers())
        .unwrap_or_default();
    crate::http_fetch::HttpFetchResponse::decode(&request, &response, response_headers, &private)
        .map_err(|e| error(e.to_string()))?;
    Ok(())
}

#[cfg(feature = "fetch")]
fn signed_http_request(
    prepared: &super::PreparedInvocation,
) -> Result<hellas_fetch::http::HttpFetchRequest, CanonicalDecodeError> {
    let input_artifact = prepared
        .input
        .artifacts
        .first()
        .ok_or_else(|| error("missing signed Fetch input"))?;
    let input_events: Vec<crate::InputEventEnvelope> =
        crate::protocol::value::decode_canonical_dag_cbor(input_artifact.bytes.as_bytes())?;
    let input =
        crate::fetch::verify_input_events(&input_events).map_err(|e| error(e.to_string()))?;
    hellas_fetch::http::HttpFetchRequest::decode(input.body.as_bytes())
        .map_err(|e| error(e.to_string()))
}

//! A generic HTTP driver. The URL and TLS contract are in the signed input;
//! provider credentials are origin-bound, held in memory, and sent only in
//! the headers admission authorised for the request.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use commonware_runtime::Clock as _;
use futures::StreamExt as _;
use hellas_executor::{
    FetchAdaptorError, FetchAdaptorFactory, FetchAdaptorSession, FetchCall, FetchProjector,
    FetchProvider, FetchProviderError, FetchProviderFuture, FetchProviderResponse,
    FetchProviderResponseHead, HttpResponseHead, PreparedFetchRequest, ProjectedFetch,
};
use hellas_fetch::http::{HttpFetchRequest, HttpResponseEvent, check_headers};
use hellas_rpc::output::{AdaptorEvent, OutputEvent, StopReason};
use hellas_rpc::{ContentId, FetchContract};
use reqwest::{
    Url,
    header::{HeaderName, HeaderValue},
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tracing::Instrument;
mod clients;
mod config;
mod oauth;
#[cfg_attr(feature = "otel", path = "http/telemetry/otel.rs")]
#[cfg_attr(not(feature = "otel"), path = "http/telemetry/noop.rs")]
mod telemetry;
pub(crate) mod tls;
pub use config::{
    HttpCredentialConfig, HttpProviderConfig, HttpSecret, HttpSecretConfig, HttpSecretStore,
};
pub use oauth::OAuthRefresh;

const CHUNK_BYTES: usize = 16 * 1024;
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the response body may go without producing a byte.
const IDLE: Duration = Duration::from_secs(90);

/// Exact DNS names (not suffixes/wildcards). Empty allows any public host.
/// Private addresses require an explicit operator opt-in and a nonempty host
/// allowlist. Resolved addresses are checked and pinned for the connection.
#[derive(Clone, Debug, Default)]
pub struct HttpEgressPolicy {
    pub allowed_hosts: Vec<String>,
    pub plain_http_hosts: Vec<String>,
    pub allow_private_addresses: bool,
}

/// In-memory account credential: the value of one header a signed operation
/// replaces. The exact HTTPS origin is operator-owned; neither a request URL
/// nor its trust anchors can widen it.
#[derive(Clone)]
pub struct HttpCredential {
    pub origin: String,
    /// Operator-owned trust boundary. Caller pins may only narrow these roots.
    pub trust_roots: hellas_fetch::HttpTrustRoots,
    pub header_name: String,
    pub header_value: HttpSecret,
}

impl std::fmt::Debug for HttpCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpCredential")
            .field("origin", &self.origin)
            .field("header_name", &self.header_name)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct HttpFetchProvider {
    environment: ContentId,
    policy: HttpEgressPolicy,
    credentials: Arc<Vec<HttpCredential>>,
    clients: Arc<clients::Clients>,
    /// Resolves refreshable credentials and times DNS and idle responses.
    context: Arc<commonware_runtime::tokio::Context>,
}

fn fault(message: &'static str) -> FetchProviderError {
    FetchProviderError::failed(message)
}

impl HttpFetchProvider {
    pub fn new(
        policy: HttpEgressPolicy,
        credentials: Vec<HttpCredential>,
        context: commonware_runtime::tokio::Context,
    ) -> Result<Self, FetchProviderError> {
        if policy.allow_private_addresses && policy.allowed_hosts.is_empty() {
            return Err(fault("private egress requires an explicit host allowlist"));
        }
        for host in policy.allowed_hosts.iter().chain(&policy.plain_http_hosts) {
            let parsed = Url::parse(&format!("https://{host}/"))
                .map_err(|_| fault("invalid egress host"))?;
            if parsed.host_str() != Some(host)
                || parsed.port().is_some()
                || !parsed.username().is_empty()
            {
                return Err(fault("egress hosts must be canonical names without ports"));
            }
        }
        for (index, credential) in credentials.iter().enumerate() {
            if credentials[..index].iter().any(|other| {
                other.origin == credential.origin && other.header_name == credential.header_name
            }) {
                return Err(fault("two credentials for one origin and header"));
            }
            hellas_fetch::HttpTls {
                roots: credential.trust_roots.clone(),
                spki_sha256: vec![],
            }
            .validate()
            .map_err(|_| fault("invalid credential trust roots"))?;
            check_headers(&[(credential.header_name.clone(), String::new())], true)
                .map_err(|_| fault("invalid credential header"))?;
            if hellas_fetch::resource::reserved_header(&credential.header_name) {
                return Err(fault("invalid credential header"));
            }
            if let HttpSecret::Value(value) = &credential.header_value {
                check_headers(&[(credential.header_name.clone(), value.clone())], true)
                    .map_err(|_| fault("invalid credential header"))?;
            }
            let parsed =
                Url::parse(&credential.origin).map_err(|_| fault("invalid credential origin"))?;
            if parsed.scheme() != "https"
                || parsed.origin().ascii_serialization() != credential.origin
            {
                return Err(fault(
                    "credential origins must be exact canonical HTTPS origins",
                ));
            }
        }
        Ok(Self {
            environment: FetchContract::http()
                .map_err(|_| fault("invalid HTTP execution contract"))?
                .manifest_id(),
            policy,
            credentials: Arc::new(credentials),
            clients: Arc::new(clients::Clients::default()),
            context: Arc::new(context),
        })
    }

    /// The credentials for exactly the headers admission authorised. Generic
    /// egress authorises none, whatever its URL.
    fn credentials(
        &self,
        replace: &[String],
        request: &HttpFetchRequest,
        url: &Url,
    ) -> Result<Vec<&HttpCredential>, FetchProviderError> {
        let origin = url.origin().ascii_serialization();
        replace
            .iter()
            .map(|name| {
                let credential = self
                    .credentials
                    .iter()
                    .find(|c| c.header_name == *name && c.origin == origin)
                    .ok_or_else(|| fault("no credential for an authorised header"))?;
                // A caller-controlled CA could impersonate the origin and
                // steal its credential. Only the operator selects this trust
                // boundary; caller pins can narrow it, never replace its roots.
                let tls = request
                    .tls
                    .as_ref()
                    .ok_or_else(|| fault("credentials require HTTPS"))?;
                if tls.roots != credential.trust_roots {
                    return Err(fault("credential trust roots mismatch"));
                }
                if request.headers.iter().any(|(header, _)| header == name) {
                    return Err(fault("request overrides a provider credential header"));
                }
                Ok(credential)
            })
            .collect()
    }

    async fn execute(
        &self,
        prepared: PreparedFetchRequest,
    ) -> Result<FetchProviderResponse, FetchProviderError> {
        let request =
            HttpFetchRequest::decode(prepared.body.as_bytes()).map_err(|error| fault(error.0))?;
        let url = request
            .parsed_url()
            .map_err(|_| fault("invalid HTTPS URL"))?;
        let host = url.host_str().ok_or_else(|| fault("missing HTTPS host"))?;
        if !self.policy.allowed_hosts.is_empty()
            && !self
                .policy
                .allowed_hosts
                .iter()
                .any(|allowed| allowed == host)
        {
            return Err(fault("HTTPS host is outside the egress policy"));
        }
        if url.scheme() == "http"
            && !self
                .policy
                .plain_http_hosts
                .iter()
                .any(|allowed| allowed == host)
        {
            return Err(fault("HTTP host is outside the plaintext egress policy"));
        }
        let origin = url.origin().ascii_serialization();
        let mut private: Vec<_> = self
            .credentials
            .iter()
            .filter(|c| c.origin == origin)
            .map(|c| c.header_name.clone())
            .collect();
        if let Some(authority) = &prepared.credentials {
            private.extend(authority.private.iter().cloned());
        }
        if prepared.credentials.is_some()
            && request
                .headers
                .iter()
                .any(|(name, _)| private.contains(name))
        {
            return Err(fault("request overrides a provider credential header"));
        }
        let credentials = match &prepared.credentials {
            Some(authority) => self.credentials(&authority.replace, &request, &url)?,
            None => Vec::new(),
        };
        let port = url
            .port_or_known_default()
            .ok_or_else(|| fault("missing HTTPS port"))?;
        let addresses: Vec<SocketAddr> =
            match url.host().ok_or_else(|| fault("missing HTTPS host"))? {
                url::Host::Ipv4(ip) => vec![SocketAddr::new(ip.into(), port)],
                url::Host::Ipv6(ip) => vec![SocketAddr::new(ip.into(), port)],
                url::Host::Domain(host) => {
                    let deadline = self.context.current() + DNS_TIMEOUT;
                    tokio::select! {
                        addresses = tokio::net::lookup_host((host, port)) => addresses,
                        () = self.context.sleep_until(deadline) => {
                            return Err(FetchProviderError::unavailable(
                                "HTTPS DNS lookup timed out",
                            ));
                        }
                    }
                    .map_err(|_| FetchProviderError::unavailable("HTTPS DNS lookup failed"))?
                    .take(65)
                    .collect()
                }
            };
        if addresses.is_empty()
            || addresses.len() > 64
            || addresses.iter().any(|address| {
                !self.policy.allow_private_addresses && !public_address(address.ip())
            })
        {
            return Err(fault("HTTPS DNS addresses are outside the egress policy"));
        }
        let client = self.clients.get(&request, &url, addresses)?;
        let method = request
            .method
            .parse()
            .map_err(|_| fault("invalid HTTP method"))?;
        // HEAD and 304 responses describe the selected representation, so
        // their Content-Length is end-to-end metadata rather than this
        // connection's framing.
        let representation_length = method == reqwest::Method::HEAD;
        let mut outbound = client.request(method, url.clone());
        for (name, value) in &request.headers {
            outbound = outbound.header(
                HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| fault("invalid HTTP header"))?,
                HeaderValue::from_str(value).map_err(|_| fault("invalid HTTP header"))?,
            );
        }
        for credential in credentials {
            let secret = credential.header_value.resolve(&self.context).await?;
            let mut value =
                HeaderValue::from_str(&secret).map_err(|_| fault("invalid credential header"))?;
            value.set_sensitive(true);
            outbound = outbound.header(&credential.header_name, value);
        }
        let mut trace = telemetry::Request::for_method(&url, &request.method);
        let response = trace
            .send(outbound.body(request.body().map_err(|_| fault("invalid HTTP body"))?))
            .instrument(trace.span.clone())
            .await
            .map_err(|_| {
                trace.fail("transport_error");
                FetchProviderError::unavailable(
                    "HTTPS transport or certificate verification failed",
                )
            })?;
        trace.status(response.status().as_u16());
        // An oversized body is refused after its head is signed, so a capped
        // 429 and a capped 200 stay distinguishable.
        let oversized = !representation_length
            && response.status().as_u16() != 304
            && response
                .content_length()
                .is_some_and(|bytes| bytes > u64::from(request.max_response_bytes));
        // A non-2xx status is still a completed HTTP exchange. Return it, with
        // its exact body, to the authenticated client; do not log it.
        // The signed head carries end-to-end headers only, without the
        // vendor account's cookies. A content-length could contradict the
        // body the events actually carry; HEAD and 304 are the exception,
        // where it sizes the representation.
        let connection = response
            .headers()
            .get_all("connection")
            .iter()
            .map(|value| {
                value
                    .to_str()
                    .map_err(|_| fault("invalid connection options"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let options: Vec<_> = connection
            .iter()
            .flat_map(|value| value.split(','))
            .collect();
        let headers = response
            .headers()
            .iter()
            .filter(|(k, _)| {
                hellas_fetch::http::attested_header(
                    k.as_str(),
                    prepared
                        .credentials
                        .as_ref()
                        .map(|c| c.response_headers.as_slice()),
                    &private,
                    &options,
                ) && (k.as_str() != "content-length"
                    || representation_length
                    || response.status().as_u16() == 304)
            })
            .map(|(k, v)| {
                Ok((
                    k.to_string(),
                    v.to_str()
                        .map_err(|_| fault("unsupported HTTP response header encoding"))?
                        .to_string(),
                ))
            })
            .collect::<Result<Vec<_>, FetchProviderError>>()?;
        check_headers(&headers, false).map_err(|_| fault("HTTP response header limit"))?;
        let head = HttpResponseHead {
            status: response.status().as_u16(),
            headers,
        };
        let limit = request.max_response_bytes as usize;
        let context = self.context.clone();
        let stream = async_stream::try_stream! {
            if oversized {
                Err(FetchProviderError::caller_limit(
                    "HTTPS response exceeds signed byte limit",
                ))?;
            }
            let mut upstream = response.bytes_stream();
            let mut received = 0usize;
            loop {
                let idle = context.sleep(IDLE);
                let next = tokio::select! {
                    next = upstream.next() => Some(next),
                    () = idle => None,
                };
                let Some(chunk) = next.ok_or_else(|| fault("HTTPS response idle timeout"))? else { break; };
                let chunk = chunk.map_err(|_| fault("HTTPS response stream failed"))?;
                received = received.checked_add(chunk.len()).ok_or_else(|| fault("HTTPS response size overflow"))?;
                if received > limit {
                    Err(FetchProviderError::caller_limit(
                        "HTTPS response exceeds signed byte limit",
                    ))?;
                }
                // Flush each upstream delivery. Waiting for a full 16 KiB
                // record otherwise holds small SSE responses until EOF.
                for part in chunk.chunks(CHUNK_BYTES) {
                    yield part.to_vec();
                }
            }
        };
        Ok(FetchProviderResponse {
            head: FetchProviderResponseHead { http: Some(head) },
            stream: Box::pin(trace.stream(stream)),
        })
    }
}

impl FetchProvider for HttpFetchProvider {
    fn execution_environment(&self) -> ContentId {
        self.environment
    }
    fn run(&self, request: PreparedFetchRequest) -> FetchProviderFuture<'_> {
        Box::pin(self.execute(request))
    }
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_unspecified()
                || ip.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0))
        }
        IpAddr::V6(ip) => {
            // Restrict to global unicast, excluding documentation, special
            // transition ranges, and mapped addresses.
            let s = ip.segments();
            (s[0] & 0xe000 == 0x2000)
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8))
                && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HttpFetchAdaptorFactory(ContentId);
impl HttpFetchAdaptorFactory {
    pub fn new() -> Result<Self, FetchAdaptorError> {
        Ok(Self(
            FetchContract::http()
                .map_err(|_| FetchAdaptorError::failed("invalid HTTP execution contract"))?
                .manifest_id(),
        ))
    }
}
impl FetchAdaptorFactory for HttpFetchAdaptorFactory {
    fn execution_environment(&self) -> ContentId {
        self.0
    }
    fn create(&self, call: &FetchCall) -> Result<FetchAdaptorSession, FetchAdaptorError> {
        HttpFetchRequest::decode(call.body.as_bytes())
            .map_err(|_| FetchAdaptorError::failed("invalid HTTPS request"))?;
        Ok(FetchAdaptorSession {
            provider_request: PreparedFetchRequest::new(call, call.body.clone()),
            projector: Box::new(HttpProjector {
                started: false,
                response_headers: call
                    .credentials
                    .as_ref()
                    .map(|c| c.response_headers.clone()),
                private: call
                    .credentials
                    .as_ref()
                    .map(|c| c.private.clone())
                    .unwrap_or_default(),
            }),
        })
    }
}
struct HttpProjector {
    response_headers: Option<Vec<String>>,
    private: Vec<String>,
    started: bool,
}
fn event(event: HttpResponseEvent) -> Result<ProjectedFetch, FetchAdaptorError> {
    hellas_rpc::fetch::encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(event)))
        .map(ProjectedFetch::Event)
        .map_err(|_| FetchAdaptorError::failed("HTTP event encoding failed"))
}
impl FetchProjector for HttpProjector {
    fn begin(
        &mut self,
        head: FetchProviderResponseHead,
    ) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        if self.started {
            return Err(FetchAdaptorError::failed("invalid HTTP response head"));
        }
        let head = head
            .http
            .ok_or_else(|| FetchAdaptorError::failed("missing HTTP response head"))?;
        if !(100..=599).contains(&head.status) {
            return Err(FetchAdaptorError::failed("invalid HTTP status"));
        }
        hellas_fetch::http::check_attested_headers(
            &head.headers,
            self.response_headers.as_deref(),
            &self.private,
        )
        .map_err(|_| FetchAdaptorError::failed("invalid HTTP response headers"))?;
        self.started = true;
        Ok(vec![event(HttpResponseEvent::Head {
            status: head.status,
            headers: head.headers,
        })?])
    }
    fn project(&mut self, bytes: &[u8]) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        if !self.started {
            return Err(FetchAdaptorError::failed("HTTP body before headers"));
        }
        Ok(vec![event(HttpResponseEvent::Body {
            base64: STANDARD.encode(bytes),
        })?])
    }
    fn finish(&mut self) -> Result<Vec<ProjectedFetch>, FetchAdaptorError> {
        if !self.started {
            return Err(FetchAdaptorError::failed("HTTP response missing"));
        }
        hellas_rpc::fetch::encode_fetch_terminal_payload(&OutputEvent::Finished {
            stop_reason: StopReason::EndOfText,
            usage: None,
        })
        .map(|payload| vec![ProjectedFetch::Terminal(payload)])
        .map_err(|_| FetchAdaptorError::failed("HTTP terminal encoding failed"))
    }
}

#[cfg(test)]
mod tests;

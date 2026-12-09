//! A generic HTTP driver. The URL and TLS contract are in the signed input;
//! provider credentials are origin-scoped and held in memory.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use commonware_runtime::Clock as _;
use futures::StreamExt as _;
use hellas_executor::{
    FetchAdaptorError, FetchAdaptorFactory, FetchAdaptorSession, FetchCall, FetchProjector,
    FetchProvider, FetchProviderError, FetchProviderFuture, FetchProviderResponse,
    FetchProviderResponseHead, FetchRequestView, HttpResponseHead, PreparedFetchRequest,
    ProjectedFetch,
};
use hellas_rpc::http_fetch::{HttpFetchRequest, check_headers};
use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent, OutputEvent, StopReason};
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
pub(crate) mod tls;
pub use config::{
    HttpCredentialConfig, HttpProviderConfig, HttpSecret, HttpSecretConfig, HttpSecretStore,
};
pub use oauth::{LOGIN_SERVICE, Login, LoginProvider, OAuthLogin, sign_in};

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

/// In-memory account credential. The exact HTTPS origins are operator-owned;
/// neither a request URL nor its trust anchors can widen this scope.
#[derive(Clone)]
pub struct HttpCredential {
    pub allowed_origins: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub allowed_methods: Vec<String>,
    /// Operator-owned trust boundary. Caller pins may only narrow these roots.
    pub trust_roots: hellas_rpc::HttpTrustRoots,
    pub header_name: String,
    pub header_value: HttpSecret,
}

impl std::fmt::Debug for HttpCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpCredential")
            .field("allowed_origins", &self.allowed_origins)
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
                credential
                    .allowed_origins
                    .iter()
                    .any(|value| other.allowed_origins.contains(value))
                    && credential.allowed_paths.iter().any(|value| {
                        other
                            .allowed_paths
                            .iter()
                            .any(|other| hellas_rpc::http_fetch::path::overlaps(value, other))
                    })
                    && credential
                        .allowed_methods
                        .iter()
                        .any(|value| other.allowed_methods.contains(value))
            }) {
                return Err(fault("overlapping HTTP credential scopes"));
            }
            hellas_rpc::HttpTls {
                roots: credential.trust_roots.clone(),
                spki_sha256: vec![],
            }
            .validate()
            .map_err(|_| fault("invalid credential trust roots"))?;
            if credential.allowed_origins.is_empty()
                || credential.allowed_paths.is_empty()
                || credential.allowed_methods.is_empty()
            {
                return Err(fault(
                    "credential requires exact origins, paths and methods",
                ));
            }
            check_headers(&[(credential.header_name.clone(), String::new())], true)
                .map_err(|_| fault("invalid credential header"))?;
            if let HttpSecret::Value(value) = &credential.header_value {
                check_headers(&[(credential.header_name.clone(), value.clone())], true)
                    .map_err(|_| fault("invalid credential header"))?;
            }
            for path in &credential.allowed_paths {
                hellas_rpc::http_fetch::path::validate_scope(path)
                    .map_err(|_| fault("credential paths must be canonical paths with at most one {segment} segment"))?;
            }
            if credential.allowed_methods.iter().any(|method| {
                !matches!(
                    method.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                )
            }) {
                return Err(fault("invalid credential method"));
            }
            for origin in &credential.allowed_origins {
                let parsed = Url::parse(origin).map_err(|_| fault("invalid credential origin"))?;
                if parsed.scheme() != "https" || parsed.origin().ascii_serialization() != *origin {
                    return Err(fault(
                        "credential origins must be exact canonical HTTPS origins",
                    ));
                }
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

    fn credential(
        &self,
        request: &HttpFetchRequest,
        url: &Url,
    ) -> Result<Option<&HttpCredential>, FetchProviderError> {
        let Some(credential) = self.credentials.iter().find(|credential| {
            credential
                .allowed_origins
                .contains(&url.origin().ascii_serialization())
                && credential
                    .allowed_paths
                    .iter()
                    .any(|path| hellas_rpc::http_fetch::path::matches(path, url.path()))
                && credential.allowed_methods.contains(&request.method)
        }) else {
            return Ok(None);
        };
        // A caller-controlled CA could impersonate the allowed origin and
        // steal its credential. Only the operator selects this trust boundary;
        // additional caller pins can narrow it, never replace its roots.
        let tls = request
            .tls
            .as_ref()
            .ok_or_else(|| fault("credentials require HTTPS"))?;
        if tls.roots != credential.trust_roots {
            return Err(fault("credential trust roots mismatch"));
        }
        if request
            .headers
            .iter()
            .any(|(name, _)| name == &credential.header_name)
        {
            return Err(fault("request overrides a provider credential header"));
        }
        Ok(Some(credential))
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
        let credential = self.credential(&request, &url)?;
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
        if let Some(credential) = credential {
            let secret = credential.header_value.resolve(&self.context).await?;
            let mut value =
                HeaderValue::from_str(&secret).map_err(|_| fault("invalid credential header"))?;
            value.set_sensitive(true);
            outbound = outbound.header(&credential.header_name, value);
        }
        let mut trace =
            crate::responses_fetch::telemetry::Request::for_method(&url, &request.method);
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
        if !representation_length
            && response.status().as_u16() != 304
            && response
                .content_length()
                .is_some_and(|bytes| bytes > u64::from(request.max_response_bytes))
        {
            return Err(FetchProviderError::caller_limit(
                "HTTPS response exceeds signed byte limit",
            ));
        }
        // A non-2xx status is still a completed HTTP exchange. Return it, with
        // its exact body, to the authenticated client; do not log it.
        // The signed head carries end-to-end headers only: hop-by-hop and
        // framing headers describe this connection, not the response, and a
        // content-length could contradict the body the events actually carry.
        // HEAD and 304 are the exception: there it sizes the representation.
        let headers = response
            .headers()
            .iter()
            .filter(|(k, _)| {
                !matches!(
                    k.as_str(),
                    "connection"
                        | "keep-alive"
                        | "proxy-authenticate"
                        | "proxy-authorization"
                        | "proxy-connection"
                        | "te"
                        | "trailer"
                        | "transfer-encoding"
                        | "upgrade"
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
            request_view: FetchRequestView::from_call(call),
            provider_request: PreparedFetchRequest::new(call, call.body.clone()),
            projector: Box::new(HttpProjector { started: false }),
        })
    }
}
struct HttpProjector {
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
        check_headers(&head.headers, false)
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

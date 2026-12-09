//! OAuth logins started by `hellas login`. Tokens live in Hellas's own secret
//! store; the access token is held in memory and renewed before it expires,
//! and rotated tokens are written back to the store.
use super::fault;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use commonware_runtime::Clock as _;
use hellas_executor::FetchProviderError;
use hellas_private::SecretStore;
use oauth2::TokenResponse as _;
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    time::{Duration, SystemTime},
};

/// The secret-store service holding logins.
pub const LOGIN_SERVICE: &str = "hellas-oauth";

/// A token this close to expiry is refreshed; a token request may take this
/// long; after a failed refresh, requests fail fast for this long.
const WINDOW: Duration = Duration::from_secs(30);

/// A credential's reference to a stored login.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthLogin {
    /// The name given to `hellas login --name`.
    pub login: String,
    /// The headless store directory; the native store by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<PathBuf>,
}

impl OAuthLogin {
    pub fn store(&self) -> Result<SecretStore, FetchProviderError> {
        let store = match &self.directory {
            None => SecretStore::native(LOGIN_SERVICE),
            Some(directory) => SecretStore::headless_files(directory.clone(), LOGIN_SERVICE),
        }
        .map_err(|_| fault("invalid login store"))?;
        store
            .validate_key(&self.login)
            .map_err(|_| fault("invalid login name"))?;
        Ok(store)
    }

    pub(super) fn refresher(self) -> Result<Refresher, FetchProviderError> {
        Refresher::new(
            self.store()?,
            self.login,
            hellas_rpc::HttpTrustRoots::WebPki,
        )
    }
}

/// A stored login: the endpoint and client to refresh with, and the tokens.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub token_url: String,
    pub client_id: String,
    pub access_token: String,
    pub refresh_token: String,
    /// Unix seconds.
    pub expires_at: u64,
}

impl Login {
    fn issued(
        token_url: String,
        client_id: String,
        response: &oauth2::basic::BasicTokenResponse,
        previous_refresh: Option<String>,
        now: SystemTime,
    ) -> Result<Self, FetchProviderError> {
        let access_token = response.access_token().secret().clone();
        let expiry = match response.expires_in() {
            Some(lifetime) => now + lifetime,
            None => jwt_expiry(&access_token).ok_or_else(|| fault("token expiry unavailable"))?,
        };
        Ok(Self {
            token_url,
            client_id,
            refresh_token: response
                .refresh_token()
                .map(|token| token.secret().clone())
                .or(previous_refresh)
                .ok_or_else(|| fault("no refresh token issued"))?,
            access_token,
            expires_at: expiry
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|_| fault("token expiry unavailable"))?
                .as_secs(),
        })
    }

    fn expiry(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(self.expires_at)
    }

    /// Blocks on native stores.
    pub fn load(store: &SecretStore, name: &str) -> Result<Self, FetchProviderError> {
        let bytes = store
            .get(name)
            .map_err(|_| fault("login store unavailable or access denied"))?
            .ok_or_else(|| fault("login not found; run hellas login"))?;
        serde_json::from_slice(&bytes).map_err(|_| fault("stored login is invalid"))
    }

    /// Blocks on native stores.
    pub fn save(&self, store: &SecretStore, name: &str) -> Result<(), FetchProviderError> {
        let bytes = serde_json::to_vec(self).map_err(|_| fault("login write failed"))?;
        store
            .set(name, &bytes)
            .map_err(|_| fault("login store unavailable or access denied"))
    }
}

/// Vendors with a device-code sign-in.
#[derive(Clone, Copy, Debug)]
pub enum LoginProvider {
    Xai,
    Openai,
}

impl LoginProvider {
    pub fn issuer(self) -> &'static str {
        match self {
            Self::Xai => "https://auth.x.ai",
            Self::Openai => "https://auth.openai.com",
        }
    }
}

/// xAI scopes: a refresh token and API access.
const XAI_SCOPES: [&str; 2] = ["offline_access", "api:access"];

#[derive(Deserialize)]
struct Discovery {
    device_authorization_endpoint: String,
    token_endpoint: String,
}

#[derive(Deserialize)]
struct OpenaiDevice {
    device_auth_id: String,
    user_code: String,
    /// Seconds, as a string.
    interval: Option<String>,
}

#[derive(Deserialize)]
struct OpenaiCode {
    authorization_code: String,
    code_verifier: String,
}

/// Signs in with a device code. `show` gets the URL and the code to enter in
/// any browser, so no browser is needed on this machine.
pub async fn sign_in(
    provider: LoginProvider,
    issuer: &str,
    client_id: String,
    roots: hellas_rpc::HttpTrustRoots,
    context: &commonware_runtime::tokio::Context,
    show: impl FnOnce(&str, &str),
) -> Result<Login, FetchProviderError> {
    let http = Http::new(roots)?;
    let issuer = issuer.trim_end_matches('/');
    let client = oauth2::basic::BasicClient::new(oauth2::ClientId::new(client_id.clone()));
    let url = |url: String| oauth2::TokenUrl::new(url).map_err(|_| fault("invalid token URL"));
    let (token_url, response) = match provider {
        // Endpoints come from xAI's published discovery document.
        LoginProvider::Xai => {
            let discovery: Discovery = http
                .json(
                    oauth2::http::Method::GET,
                    &format!("{issuer}/.well-known/openid-configuration"),
                    None,
                )
                .await?
                .ok_or_else(|| fault("discovery document unavailable"))?;
            let client = client
                .set_device_authorization_url(
                    oauth2::DeviceAuthorizationUrl::new(discovery.device_authorization_endpoint)
                        .map_err(|_| fault("invalid device authorization URL"))?,
                )
                .set_token_uri(url(discovery.token_endpoint.clone())?);
            let device: oauth2::StandardDeviceAuthorizationResponse = client
                .exchange_device_code()
                .add_scopes(XAI_SCOPES.map(|scope| oauth2::Scope::new(scope.into())))
                .request_async(&http)
                .await
                .map_err(refused)?;
            show(device.verification_uri(), device.user_code().secret());
            let response = client
                .exchange_device_access_token(&device)
                .request_async(&http, |wait| context.sleep(wait), None)
                .await
                .map_err(refused)?;
            (discovery.token_endpoint, response)
        }
        // OpenAI's device flow is not in its discovery document; these are
        // the endpoints and refresh URL of its open-source Codex CLI.
        LoginProvider::Openai => {
            let device: OpenaiDevice = http
                .json(
                    oauth2::http::Method::POST,
                    &format!("{issuer}/api/accounts/deviceauth/usercode"),
                    Some(serde_json::json!({ "client_id": client_id })),
                )
                .await?
                .ok_or_else(|| fault("device sign-in unavailable"))?;
            show(&format!("{issuer}/codex/device"), &device.user_code);
            let interval = device
                .interval
                .and_then(|seconds| seconds.trim().parse().ok())
                .unwrap_or(5);
            let deadline = context.current() + Duration::from_secs(15 * 60);
            let poll = serde_json::json!({
                "device_auth_id": device.device_auth_id,
                "user_code": device.user_code,
            });
            let code: OpenaiCode = loop {
                // Not found or forbidden means the code is not approved yet.
                if let Some(code) = http
                    .json(
                        oauth2::http::Method::POST,
                        &format!("{issuer}/api/accounts/deviceauth/token"),
                        Some(poll.clone()),
                    )
                    .await?
                {
                    break code;
                }
                if context.current() > deadline {
                    return Err(fault("device code expired"));
                }
                context.sleep(Duration::from_secs(interval)).await;
            };
            let token_url = format!("{issuer}/oauth/token");
            let response = client
                .set_token_uri(url(token_url.clone())?)
                .set_redirect_uri(
                    oauth2::RedirectUrl::new(format!("{issuer}/deviceauth/callback"))
                        .map_err(|_| fault("invalid redirect URL"))?,
                )
                .exchange_code(oauth2::AuthorizationCode::new(code.authorization_code))
                .set_pkce_verifier(oauth2::PkceCodeVerifier::new(code.code_verifier))
                .request_async(&http)
                .await
                .map_err(refused)?;
            (token_url, response)
        }
    };
    Login::issued(token_url, client_id, &response, None, context.current())
}

pub struct Refresher {
    store: SecretStore,
    name: String,
    http: Http,
    state: tokio::sync::Mutex<State>,
}

#[derive(Default)]
struct State {
    token: Option<(String, SystemTime)>,
    /// When the last refresh started, while it has not succeeded.
    failed: Option<SystemTime>,
}

impl Refresher {
    pub(super) fn new(
        store: SecretStore,
        name: String,
        roots: hellas_rpc::HttpTrustRoots,
    ) -> Result<Self, FetchProviderError> {
        Ok(Self {
            store,
            name,
            http: Http::new(roots)?,
            state: Default::default(),
        })
    }

    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&SecretStore, &str) -> Result<T, FetchProviderError> + Send + 'static,
    ) -> Result<T, FetchProviderError> {
        let (store, name) = (self.store.clone(), self.name.clone());
        tokio::task::spawn_blocking(move || work(&store, &name))
            .await
            .map_err(|_| fault("login store worker failed"))?
    }

    /// The access token, refreshed when it is close to expiry.
    pub(super) async fn access_token(
        &self,
        context: &commonware_runtime::tokio::Context,
    ) -> Result<String, FetchProviderError> {
        let mut state = self.state.lock().await;
        let now = context.current();
        if let Some((token, expiry)) = &state.token
            && now + WINDOW < *expiry
        {
            return Ok(token.clone());
        }
        if state
            .failed
            .as_mut()
            .is_some_and(|started| hellas_wire::admission::elapsed_since(started, now) < WINDOW)
        {
            return Err(fault("credential refresh is cooling down"));
        }
        // The store may hold a token from an earlier refresh or a new login.
        let login = self.blocking(Login::load).await?;
        if now + WINDOW < login.expiry() {
            state.token = Some((login.access_token.clone(), login.expiry()));
            return Ok(login.access_token);
        }
        state.failed = Some(now);
        let refresh_token = oauth2::RefreshToken::new(login.refresh_token.clone());
        let response =
            oauth2::basic::BasicClient::new(oauth2::ClientId::new(login.client_id.clone()))
                .set_token_uri(
                    oauth2::TokenUrl::new(login.token_url.clone())
                        .map_err(|_| fault("invalid token URL"))?,
                )
                .exchange_refresh_token(&refresh_token)
                .request_async(&self.http)
                .await
                .map_err(|_| fault("token refresh failed"))?;
        let next = Login::issued(
            login.token_url,
            login.client_id,
            &response,
            Some(login.refresh_token),
            now,
        )?;
        let token = (next.access_token.clone(), next.expiry());
        self.blocking(move |store, name| next.save(store, name))
            .await?;
        state.failed = None;
        state.token = Some(token.clone());
        Ok(token.0)
    }
}

/// The token client: no proxy, no redirects, no retries, HTTPS only.
struct Http(reqwest::Client);

impl Http {
    fn new(roots: hellas_rpc::HttpTrustRoots) -> Result<Self, FetchProviderError> {
        let tls = super::tls::config(&hellas_rpc::HttpTls {
            roots,
            spki_sha256: vec![],
        })
        .map_err(fault)?;
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(WINDOW)
            .https_only(true)
            .tls_backend_preconfigured(tls)
            .build()
            .map(Self)
            .map_err(|_| fault("HTTPS client initialization failed"))
    }

    async fn send(
        &self,
        request: oauth2::HttpRequest,
    ) -> Result<oauth2::HttpResponse, FetchProviderError> {
        let request = request
            .try_into()
            .map_err(|_| fault("invalid token request"))?;
        let response = self
            .0
            .execute(request)
            .await
            .map_err(|_| fault("token endpoint unavailable"))?;
        let mut head = oauth2::http::Response::builder().status(response.status());
        for (name, value) in response.headers() {
            head = head.header(name, value);
        }
        let body = response
            .bytes()
            .await
            .map_err(|_| fault("token endpoint unavailable"))?;
        head.body(body.to_vec())
            .map_err(|_| fault("invalid token response"))
    }

    /// A JSON exchange; `None` when the endpoint answers 403 or 404.
    async fn json<T: serde::de::DeserializeOwned>(
        &self,
        method: oauth2::http::Method,
        url: &str,
        body: Option<serde_json::Value>,
    ) -> Result<Option<T>, FetchProviderError> {
        let mut request = oauth2::http::Request::builder()
            .method(method)
            .uri(url)
            .header("accept", "application/json");
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let body = body.map_or_else(Vec::new, |body| body.to_string().into_bytes());
        let response = self
            .send(
                request
                    .body(body)
                    .map_err(|_| fault("invalid sign-in URL"))?,
            )
            .await?;
        match response.status().as_u16() {
            200 => serde_json::from_slice(response.body())
                .map(Some)
                .map_err(|_| fault("invalid sign-in response")),
            403 | 404 => Ok(None),
            _ => Err(fault("sign-in refused")),
        }
    }
}

/// Token requests go through the hardened client above.
impl<'c> oauth2::AsyncHttpClient<'c> for Http {
    type Error = FetchProviderError;
    type Future = std::pin::Pin<
        Box<dyn Future<Output = Result<oauth2::HttpResponse, FetchProviderError>> + Send + 'c>,
    >;
    fn call(&'c self, request: oauth2::HttpRequest) -> Self::Future {
        Box::pin(self.send(request))
    }
}

fn refused<E>(_: E) -> FetchProviderError {
    fault("sign-in refused")
}

/// The `exp` claim of a JWT. Its signature is the upstream's to check.
fn jwt_expiry(token: &str) -> Option<SystemTime> {
    let claims = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    let exp = serde_json::from_slice::<serde_json::Value>(&claims)
        .ok()?
        .get("exp")?
        .as_u64()?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(exp))
}

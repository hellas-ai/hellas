//! OAuth sign-ins started by `hellas upstreams login`. Tokens live in
//! Hellas's own secret store; the access token is held in memory and renewed
//! before it expires, and rotated tokens are written back to the same entry.
//! One process shares one refresher per entry, so one rotating refresh token
//! is sent at a time.
use super::fault;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use commonware_runtime::Clock as _;
use hellas_executor::FetchProviderError;
use hellas_private::{SecretStore, Zeroizing};
use oauth2::TokenResponse as _;
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, SystemTime},
};

/// The secret-store service holding sign-ins.
pub const LOGIN_SERVICE: &str = "hellas-oauth";

/// A token this close to expiry is refreshed; a token request may take this
/// long; after a failed refresh, requests fail fast for this long.
const WINDOW: Duration = Duration::from_secs(30);

/// The bounds on an access token lifetime the vendor states. A running node
/// keeps using a token it holds until it expires, so the upper bound is also
/// how long a sign-out can take to reach it.
pub const MIN_LIFETIME: Duration = Duration::from_secs(60);
pub const MAX_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The device sign-in gives up after this long, whatever the vendor says,
/// and polls no faster or slower than these.
const DEVICE_DEADLINE: Duration = Duration::from_secs(15 * 60);
const MIN_POLL: Duration = Duration::from_secs(1);
const MAX_POLL: Duration = Duration::from_secs(60);

/// The longest user code printed for the operator to type.
const MAX_USER_CODE: usize = 32;

const SIGN_IN_AGAIN: &str = "run hellas upstreams login again";

/// Vendors with a device-code sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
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

/// A credential signed in with `hellas upstreams login`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "OAuthFields")]
pub struct OAuthLogin {
    /// The vendor whose device-code sign-in issued the tokens.
    pub login: LoginProvider,
    /// The store entry holding them; an upstream's defaults to its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The OAuth client to sign in as. Hellas has no registered client of its
    /// own, so the operator supplies one here or with `--client-id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Keep the sign-in in private files under this directory (headless)
    /// instead of the native secret store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<PathBuf>,
}

/// The accepted fields, plus the refresh-file fields it replaced so that an
/// old configuration is refused by name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OAuthFields {
    #[serde(default)]
    login: Option<LoginProvider>,
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    directory: Option<PathBuf>,
    #[serde(default)]
    token_url: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    refresh_token_field: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    scope: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    trust_roots: Option<serde::de::IgnoredAny>,
}

impl TryFrom<OAuthFields> for OAuthLogin {
    type Error = String;
    fn try_from(fields: OAuthFields) -> Result<Self, String> {
        for (name, present) in [
            ("oauth.token_url", fields.token_url.is_some()),
            (
                "oauth.refresh_token_field",
                fields.refresh_token_field.is_some(),
            ),
            ("oauth.scope", fields.scope.is_some()),
            ("oauth.trust_roots", fields.trust_roots.is_some()),
        ] {
            if present {
                return Err(super::config::retired(name));
            }
        }
        Ok(Self {
            login: fields.login.ok_or("missing field `login`")?,
            account: fields.account,
            client_id: fields.client_id,
            directory: fields.directory,
        })
    }
}

impl OAuthLogin {
    /// The store and entry name holding this sign-in.
    pub fn entry(&self) -> Result<(SecretStore, String), FetchProviderError> {
        let account = self
            .account
            .clone()
            .ok_or_else(|| fault("an OAuth credential needs an account"))?;
        let store = match &self.directory {
            None => SecretStore::native(LOGIN_SERVICE),
            Some(directory) => SecretStore::headless_files(
                std::path::absolute(directory).map_err(|_| fault("invalid sign-in store"))?,
                LOGIN_SERVICE,
            ),
        }
        .map_err(|_| fault("invalid sign-in store"))?;
        store.validate_key(&account).map_err(|_| {
            fault("an OAuth account name uses 1-128 ASCII letters, digits, hyphens or underscores")
        })?;
        Ok((store, account))
    }

    /// What a stored sign-in must match before this upstream uses it.
    pub fn binding(&self, issuer: &str) -> Result<Binding, FetchProviderError> {
        Ok(Binding {
            login: self.login,
            client_id: self.client_id.clone(),
            token_origin: origin(issuer).ok_or_else(|| fault("invalid sign-in issuer"))?,
        })
    }

    pub(super) fn secret(&self, prefix: String) -> Result<super::HttpSecret, FetchProviderError> {
        let (store, account) = self.entry()?;
        Ok(super::HttpSecret::OAuth {
            refresher: Refresher::shared(store, account, hellas_fetch::HttpTrustRoots::WebPki)?,
            binding: self.binding(self.login.issuer())?,
            prefix,
        })
    }
}

fn origin(url: &str) -> Option<url::Origin> {
    let origin = url::Url::parse(url).ok()?.origin();
    origin.is_tuple().then_some(origin)
}

/// The vendor, client and token endpoint an upstream's configuration expects
/// of its sign-in. A stored sign-in made for another is refused rather than
/// sent, so changing an upstream's vendor or client needs a new sign-in.
#[derive(Clone, Debug)]
pub struct Binding {
    login: LoginProvider,
    /// Checked when the configuration names a client.
    client_id: Option<String>,
    token_origin: url::Origin,
}

impl Binding {
    fn check(&self, login: &Login) -> Result<(), FetchProviderError> {
        if login.login == self.login
            && self
                .client_id
                .as_ref()
                .is_none_or(|client| *client == login.client_id)
            && origin(&login.token_url).as_ref() == Some(&self.token_origin)
        {
            Ok(())
        } else {
            Err(FetchProviderError::failed(format!(
                "the stored sign-in was made for another vendor, client or token endpoint than this upstream's; {SIGN_IN_AGAIN}"
            )))
        }
    }
}

/// A stored sign-in: the vendor, endpoint and client it was made with, and
/// the tokens.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub login: LoginProvider,
    pub token_url: String,
    pub client_id: String,
    #[serde(with = "zeroized")]
    pub access_token: Zeroizing<String>,
    #[serde(with = "zeroized")]
    pub refresh_token: Zeroizing<String>,
    /// Unix seconds.
    pub expires_at: u64,
}

/// Token text kept in `Zeroizing` in memory and plain in the store's JSON.
mod zeroized {
    use super::Zeroizing;
    use serde::Deserialize as _;

    pub fn serialize<S: serde::Serializer>(
        value: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

/// When a token issued `now` expires: its stated lifetime clamped to
/// [`MIN_LIFETIME`, `MAX_LIFETIME`], else its JWT `exp` no later than
/// `MAX_LIFETIME` away. `None` when it states neither.
fn expiry(
    response: &oauth2::basic::BasicTokenResponse,
    access_token: &str,
    now: SystemTime,
) -> Option<SystemTime> {
    let lifetime = match response.expires_in() {
        Some(lifetime) => lifetime.clamp(MIN_LIFETIME, MAX_LIFETIME),
        None => Duration::from_secs(jwt_expiry(access_token)?.saturating_sub(unix_seconds(now)))
            .min(MAX_LIFETIME),
    };
    now.checked_add(lifetime)
}

fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl Login {
    /// The sign-in a token response issued. Infallible apart from a missing
    /// refresh token, so a rotated refresh token reaches the store before
    /// anything else can fail; an unstated expiry is stored as expired and
    /// reported by the caller.
    fn issued(
        login: LoginProvider,
        token_url: String,
        client_id: String,
        response: &oauth2::basic::BasicTokenResponse,
        previous_refresh: Option<Zeroizing<String>>,
        now: SystemTime,
    ) -> Result<(Self, bool), FetchProviderError> {
        let access_token = Zeroizing::new(response.access_token().secret().clone());
        let expires = expiry(response, &access_token, now);
        let refresh_token = response
            .refresh_token()
            .map(|token| Zeroizing::new(token.secret().clone()))
            .or(previous_refresh)
            .ok_or_else(|| fault("no refresh token issued"))?;
        Ok((
            Self {
                login,
                token_url,
                client_id,
                access_token,
                refresh_token,
                expires_at: expires.map_or(0, unix_seconds),
            },
            expires.is_some(),
        ))
    }

    fn expiry(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(self.expires_at))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }

    /// Whether its access token is good beyond the refresh window.
    fn fresh(&self, now: SystemTime) -> bool {
        now.checked_add(WINDOW)
            .is_some_and(|soon| soon < self.expiry())
    }

    /// Blocks on native stores.
    pub fn load(store: &SecretStore, account: &str) -> Result<Self, FetchProviderError> {
        Self::stored(store, account)?
            .ok_or_else(|| fault("not signed in; run hellas upstreams login"))
    }

    /// The entry, if there is one. Blocks on native stores.
    fn stored(store: &SecretStore, account: &str) -> Result<Option<Self>, FetchProviderError> {
        let Some(bytes) = store
            .get(account)
            .map_err(|_| fault("sign-in store unavailable or access denied"))?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes).map(Some).map_err(|_| {
            FetchProviderError::failed(format!("stored sign-in is invalid; {SIGN_IN_AGAIN}"))
        })
    }

    /// Blocks on native stores.
    pub fn save(&self, store: &SecretStore, account: &str) -> Result<(), FetchProviderError> {
        let bytes =
            Zeroizing::new(serde_json::to_vec(self).map_err(|_| fault("sign-in write failed"))?);
        store
            .set(account, &bytes)
            .map_err(|_| fault("sign-in store unavailable or access denied"))
    }

    /// Saves a refreshed sign-in unless the entry changed underneath: a
    /// deleted entry (a sign-out) stays deleted, and an entry holding another
    /// refresh token (a new sign-in) is kept and returned. Blocks on native
    /// stores.
    fn commit(
        &self,
        replaced: &str,
        store: &SecretStore,
        account: &str,
    ) -> Result<Committed, FetchProviderError> {
        match Self::stored(store, account)? {
            None => Ok(Committed::SignedOut),
            Some(stored)
                if *stored.refresh_token != replaced
                    && stored.refresh_token != self.refresh_token =>
            {
                Ok(Committed::Replaced(stored))
            }
            Some(_) => self.save(store, account).map(|()| Committed::Saved),
        }
    }
}

enum Committed {
    Saved,
    SignedOut,
    /// A new sign-in replaced the one refreshed.
    Replaced(Login),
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

/// The code the vendor asks the operator to type, if it is short printable
/// ASCII: anything else could carry terminal control sequences.
fn printable(code: &str) -> Result<&str, FetchProviderError> {
    if !code.is_empty() && code.len() <= MAX_USER_CODE && code.bytes().all(|b| b.is_ascii_graphic())
    {
        Ok(code)
    } else {
        Err(fault("the sign-in server sent an unprintable user code"))
    }
}

/// Signs in with a device code. `show` gets the URL and the code to enter in
/// any browser, so no browser is needed on this machine.
pub async fn sign_in(
    provider: LoginProvider,
    issuer: &str,
    client_id: String,
    roots: hellas_fetch::HttpTrustRoots,
    context: &commonware_runtime::tokio::Context,
    show: impl FnOnce(&str, &str),
) -> Result<Login, FetchProviderError> {
    let http = Http::new(roots)?;
    let issuer = issuer.trim_end_matches('/');
    let issuer_origin = origin(issuer).ok_or_else(|| fault("invalid sign-in issuer"))?;
    let client = oauth2::basic::BasicClient::new(oauth2::ClientId::new(client_id.clone()));
    let url = |url: String| oauth2::TokenUrl::new(url).map_err(|_| fault("invalid token URL"));
    let (token_url, response) = match provider {
        // Endpoints come from xAI's published discovery document, and must
        // stay on the issuer's origin.
        LoginProvider::Xai => {
            let discovery: Discovery = http
                .json(
                    oauth2::http::Method::GET,
                    &format!("{issuer}/.well-known/openid-configuration"),
                    None,
                )
                .await?
                .ok_or_else(|| fault("discovery document unavailable"))?;
            for endpoint in [
                &discovery.device_authorization_endpoint,
                &discovery.token_endpoint,
            ] {
                if origin(endpoint).as_ref() != Some(&issuer_origin) {
                    return Err(fault(
                        "the discovery document names an endpoint off the issuer's origin",
                    ));
                }
            }
            let client = client
                .set_device_authorization_url(
                    oauth2::DeviceAuthorizationUrl::new(discovery.device_authorization_endpoint)
                        .map_err(|_| fault("invalid device authorization URL"))?,
                )
                .set_token_uri(url(discovery.token_endpoint.clone())?);
            let exchange = Exchange::new(&http);
            let device: oauth2::StandardDeviceAuthorizationResponse = client
                .exchange_device_code()
                .add_scopes(XAI_SCOPES.map(|scope| oauth2::Scope::new(scope.into())))
                .request_async(&exchange)
                .await
                .map_err(|error| exchange.failed("device sign-in", error))?;
            show(
                device.verification_uri(),
                printable(device.user_code().secret())?,
            );
            let exchange = Exchange::new(&http);
            let response = client
                .exchange_device_access_token(&device)
                .request_async(
                    &exchange,
                    |wait| context.sleep(wait.clamp(MIN_POLL, MAX_POLL)),
                    Some(DEVICE_DEADLINE),
                )
                .await
                .map_err(|error| exchange.failed("device sign-in", error))?;
            (discovery.token_endpoint, response)
        }
        // OpenAI's device flow is not in its discovery document; these are
        // the endpoints of its open-source Codex CLI.
        LoginProvider::Openai => {
            let device: OpenaiDevice = http
                .json(
                    oauth2::http::Method::POST,
                    &format!("{issuer}/api/accounts/deviceauth/usercode"),
                    Some(serde_json::json!({ "client_id": client_id })),
                )
                .await?
                .ok_or_else(|| fault("device sign-in unavailable"))?;
            show(
                &format!("{issuer}/codex/device"),
                printable(&device.user_code)?,
            );
            let interval = device
                .interval
                .and_then(|seconds| seconds.trim().parse().ok())
                .map_or(Duration::from_secs(5), Duration::from_secs)
                .clamp(MIN_POLL, MAX_POLL);
            let deadline = context.current() + DEVICE_DEADLINE;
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
                context.sleep(interval).await;
            };
            let token_url = format!("{issuer}/oauth/token");
            let exchange = Exchange::new(&http);
            let response = client
                .set_token_uri(url(token_url.clone())?)
                .set_redirect_uri(
                    oauth2::RedirectUrl::new(format!("{issuer}/deviceauth/callback"))
                        .map_err(|_| fault("invalid redirect URL"))?,
                )
                .exchange_code(oauth2::AuthorizationCode::new(code.authorization_code))
                .set_pkce_verifier(oauth2::PkceCodeVerifier::new(code.code_verifier))
                .request_async(&exchange)
                .await
                .map_err(|error| exchange.failed("device sign-in", error))?;
            (token_url, response)
        }
    };
    let (login, expires) = Login::issued(
        provider,
        token_url,
        client_id,
        &response,
        None,
        context.current(),
    )?;
    if !expires {
        return Err(fault("token expiry unavailable"));
    }
    Ok(login)
}

/// Every live refresher in this process, one per sign-in entry.
static REFRESHERS: Mutex<Vec<Weak<Refresher>>> = Mutex::new(Vec::new());

/// Renews one stored sign-in. A process holds one per entry, shared by every
/// upstream and backend generation using it, so one refresh is in flight at a
/// time and the rotating refresh token is never sent twice.
pub struct Refresher {
    store: SecretStore,
    account: String,
    roots: hellas_fetch::HttpTrustRoots,
    http: Http,
    state: tokio::sync::Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The sign-in last loaded, refreshed or adopted.
    login: Option<Login>,
    /// The refresh token the store holds, while `login` is refreshed from it
    /// but not yet saved: the vendor has rotated it, so memory holds the only
    /// copy of the new one until a save succeeds.
    unsaved: Option<Zeroizing<String>>,
    /// When the last refresh started, while it has not succeeded.
    failed: Option<SystemTime>,
}

impl Refresher {
    /// The process's refresher for `account` in `store`, made on first use.
    pub(super) fn shared(
        store: SecretStore,
        account: String,
        roots: hellas_fetch::HttpTrustRoots,
    ) -> Result<Arc<Self>, FetchProviderError> {
        let mut live = REFRESHERS.lock().unwrap_or_else(PoisonError::into_inner);
        live.retain(|refresher| refresher.strong_count() > 0);
        if let Some(refresher) = live.iter().filter_map(Weak::upgrade).find(|refresher| {
            refresher.store == store && refresher.account == account && refresher.roots == roots
        }) {
            return Ok(refresher);
        }
        let refresher = Arc::new(Self {
            http: Http::new(roots.clone())?,
            store,
            account,
            roots,
            state: Default::default(),
        });
        live.push(Arc::downgrade(&refresher));
        Ok(refresher)
    }

    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&SecretStore, &str) -> Result<T, FetchProviderError> + Send + 'static,
    ) -> Result<T, FetchProviderError> {
        let (store, account) = (self.store.clone(), self.account.clone());
        tokio::task::spawn_blocking(move || work(&store, &account))
            .await
            .map_err(|_| fault("sign-in store worker failed"))?
    }

    /// Saves `login`, refreshed from `replaced`, unless the entry changed
    /// underneath, and makes memory agree with the store. Whether `login`
    /// is the sign-in kept, rather than a newer one from the store.
    async fn commit(
        &self,
        state: &mut State,
        login: Login,
        replaced: Zeroizing<String>,
    ) -> Result<bool, FetchProviderError> {
        let saving = login.clone();
        let removed = replaced.clone();
        match self
            .blocking(move |store, account| saving.commit(&removed, store, account))
            .await
        {
            Ok(Committed::Saved) => {
                state.login = Some(login);
                state.unsaved = None;
                Ok(true)
            }
            Ok(Committed::Replaced(stored)) => {
                state.login = Some(stored);
                state.unsaved = None;
                Ok(false)
            }
            Ok(Committed::SignedOut) => {
                state.login = None;
                state.unsaved = None;
                Err(fault(
                    "signed out of this upstream; run hellas upstreams login",
                ))
            }
            Err(error) => {
                tracing::warn!(account = %self.account, %error, "refreshed sign-in not saved; keeping it in memory");
                state.login = Some(login);
                state.unsaved = Some(replaced);
                Err(error)
            }
        }
    }

    /// The access token, refreshed when it is close to expiry, from a
    /// sign-in that matches `binding`.
    pub(super) async fn access_token(
        &self,
        binding: &Binding,
        context: &commonware_runtime::tokio::Context,
    ) -> Result<Zeroizing<String>, FetchProviderError> {
        let mut state = self.state.lock().await;
        let now = context.current();
        // A refreshed sign-in the store has not taken yet is saved first.
        if let (Some(login), Some(replaced)) = (state.login.clone(), state.unsaved.clone()) {
            match self.commit(&mut state, login, replaced).await {
                Err(_) if state.unsaved.is_some() => {}
                result => {
                    result?;
                }
            }
        }
        if let Some(login) = &state.login
            && login.fresh(now)
        {
            binding.check(login)?;
            return Ok(login.access_token.clone());
        }
        if state
            .failed
            .as_mut()
            .is_some_and(|started| hellas_wire::admission::elapsed_since(started, now) < WINDOW)
        {
            return Err(fault("credential refresh is cooling down"));
        }
        // The store may hold a token from an earlier refresh or a new
        // sign-in, unless memory holds the only copy of the newest one.
        let login = match state.login.clone() {
            Some(login) if state.unsaved.is_some() => login,
            _ => {
                let login = self.blocking(Login::load).await?;
                state.login = Some(login.clone());
                login
            }
        };
        binding.check(&login)?;
        if login.fresh(now) {
            return Ok(login.access_token);
        }
        state.failed = Some(now);
        // The refresh token the store still holds: an unsaved sign-in's
        // ancestor, else the one about to be replaced.
        let replaced = state
            .unsaved
            .clone()
            .unwrap_or_else(|| login.refresh_token.clone());
        let (next, expires) = self.refresh(login, now).await.inspect_err(|error| {
            tracing::warn!(account = %self.account, %error, "OAuth refresh failed");
        })?;
        state.failed = None;
        // The vendor has rotated the refresh token: store it before anything
        // else can fail.
        let ours = self.commit(&mut state, next, replaced).await?;
        if ours && !expires {
            state.failed = Some(now);
            return Err(fault("token expiry unavailable"));
        }
        let login = state
            .login
            .as_ref()
            .ok_or_else(|| fault("not signed in; run hellas upstreams login"))?;
        binding.check(login)?;
        // A sign-in made during the refresh is used only while it is fresh.
        if !ours && !login.fresh(now) {
            return Err(fault("the sign-in changed during its refresh; retry"));
        }
        Ok(login.access_token.clone())
    }

    async fn refresh(
        &self,
        login: Login,
        now: SystemTime,
    ) -> Result<(Login, bool), FetchProviderError> {
        let refresh_token = oauth2::RefreshToken::new(login.refresh_token.to_string());
        let exchange = Exchange::new(&self.http);
        let response =
            oauth2::basic::BasicClient::new(oauth2::ClientId::new(login.client_id.clone()))
                .set_token_uri(
                    oauth2::TokenUrl::new(login.token_url.clone())
                        .map_err(|_| fault("invalid token URL"))?,
                )
                .exchange_refresh_token(&refresh_token)
                .request_async(&exchange)
                .await
                .map_err(|error| exchange.failed("token refresh", error))?;
        Login::issued(
            login.login,
            login.token_url,
            login.client_id,
            &response,
            Some(login.refresh_token),
            now,
        )
    }
}

/// The token client: no proxy, no redirects, no retries, HTTPS only.
struct Http(reqwest::Client);

impl Http {
    fn new(roots: hellas_fetch::HttpTrustRoots) -> Result<Self, FetchProviderError> {
        let tls = super::tls::config(&hellas_fetch::HttpTls {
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
            status => Err(FetchProviderError::failed(format!(
                "sign-in refused: HTTP {status}"
            ))),
        }
    }
}

/// One OAuth exchange through the hardened client, remembering the last
/// HTTP status so a failure can name it.
struct Exchange<'h> {
    http: &'h Http,
    status: AtomicU16,
}

impl<'h> Exchange<'h> {
    fn new(http: &'h Http) -> Self {
        Self {
            http,
            status: AtomicU16::new(0),
        }
    }

    /// The non-secret cause of a failed exchange: the HTTP status and the
    /// OAuth `error` code, never the response body.
    fn failed<T: oauth2::ErrorResponse>(
        &self,
        what: &str,
        error: oauth2::RequestTokenError<FetchProviderError, T>,
    ) -> FetchProviderError {
        let status = self.status.load(Ordering::Relaxed);
        let cause = match error {
            oauth2::RequestTokenError::Request(error) => return error,
            oauth2::RequestTokenError::ServerResponse(response) => {
                let code = serde_json::to_value(&response)
                    .ok()
                    .and_then(|value| value.get("error")?.as_str().map(str::to_owned))
                    .filter(|code| {
                        !code.is_empty()
                            && code.len() <= 64
                            && code
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
                    })
                    .unwrap_or_else(|| "unrecognized".into());
                format!("HTTP {status}, OAuth error {code}")
            }
            oauth2::RequestTokenError::Parse(..) => format!("HTTP {status}, unreadable response"),
            oauth2::RequestTokenError::Other(_) => format!("HTTP {status}, invalid response"),
        };
        FetchProviderError::failed(format!("{what} failed: {cause}"))
    }
}

/// Token requests go through the hardened client above.
impl<'c> oauth2::AsyncHttpClient<'c> for Exchange<'_> {
    type Error = FetchProviderError;
    type Future = std::pin::Pin<
        Box<dyn Future<Output = Result<oauth2::HttpResponse, FetchProviderError>> + Send + 'c>,
    >;
    fn call(&'c self, request: oauth2::HttpRequest) -> Self::Future {
        Box::pin(async move {
            let response = self.http.send(request).await?;
            self.status
                .store(response.status().as_u16(), Ordering::Relaxed);
            Ok(response)
        })
    }
}

/// The `exp` claim of a JWT, in Unix seconds. Its signature is the
/// upstream's to check.
fn jwt_expiry(token: &str) -> Option<u64> {
    let claims = Zeroizing::new(URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?);
    serde_json::from_slice::<serde_json::Value>(&claims)
        .ok()?
        .get("exp")?
        .as_u64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stated_lifetimes_are_clamped_without_overflow() {
        let now = hellas_channel::test_support::context().current();
        let issued = |fields: serde_json::Value| -> Option<Duration> {
            let mut response =
                serde_json::json!({"access_token": "opaque", "token_type": "bearer"});
            response
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            let response: oauth2::basic::BasicTokenResponse =
                serde_json::from_value(response).unwrap();
            let access = response.access_token().secret().clone();
            Some(
                expiry(&response, &access, now)?
                    .duration_since(now)
                    .unwrap(),
            )
        };
        let jwt = |exp: u64| {
            format!(
                "e30.{}.sig",
                URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#))
            )
        };
        assert_eq!(
            issued(serde_json::json!({"expires_in": 0})),
            Some(MIN_LIFETIME)
        );
        assert_eq!(
            issued(serde_json::json!({"expires_in": 600})),
            Some(Duration::from_secs(600))
        );
        assert_eq!(
            issued(serde_json::json!({"expires_in": u64::MAX})),
            Some(MAX_LIFETIME)
        );
        assert_eq!(
            issued(serde_json::json!({"access_token": jwt(u64::MAX)})),
            Some(MAX_LIFETIME)
        );
        assert_eq!(
            issued(serde_json::json!({"access_token": jwt(0)})),
            Some(Duration::ZERO)
        );
        assert_eq!(issued(serde_json::json!({})), None);
    }
}

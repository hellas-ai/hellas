//! OAuth refresh for a login file: the access token is held in memory and
//! renewed before it expires; rotated tokens are written back to the file.
use super::config::{read_credential, text_field};
use super::fault;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use commonware_runtime::Clock as _;
use hellas_executor::FetchProviderError;
use oauth2::{EndpointNotSet, EndpointSet, TokenResponse as _};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    time::{Duration, SystemTime},
};

/// A token this close to expiry is refreshed; a token request may take this
/// long; after a failed refresh, requests fail fast for this long.
const WINDOW: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthRefresh {
    pub token_url: String,
    pub client_id: String,
    /// A key or JSON pointer in `secret_file`.
    pub refresh_token_field: String,
    /// Space-separated scopes, when the provider requires them on refresh.
    #[serde(default)]
    pub scope: Option<String>,
    /// Trust roots for the token endpoint; public WebPKI by default.
    #[serde(default)]
    pub trust_roots: Option<hellas_fetch::HttpTrustRoots>,
}

type Client = oauth2::basic::BasicClient<
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
>;

pub struct Refresher {
    oauth: Client,
    http: reqwest::Client,
    refresh_token_field: String,
    scope: Option<String>,
    state: tokio::sync::Mutex<State>,
}

#[derive(Default)]
struct State {
    token: Option<(String, SystemTime)>,
    /// When the last refresh started, while it has not succeeded.
    failed: Option<SystemTime>,
}

impl OAuthRefresh {
    pub(super) fn refresher(self) -> Result<Refresher, FetchProviderError> {
        let token_url =
            oauth2::TokenUrl::new(self.token_url).map_err(|_| fault("invalid token URL"))?;
        let tls = super::tls::config(&hellas_fetch::HttpTls {
            roots: self
                .trust_roots
                .unwrap_or(hellas_fetch::HttpTrustRoots::WebPki),
            spki_sha256: vec![],
        })
        .map_err(fault)?;
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(WINDOW)
            .https_only(true)
            .tls_backend_preconfigured(tls)
            .build()
            .map_err(|_| fault("HTTPS client initialization failed"))?;
        Ok(Refresher {
            oauth: oauth2::basic::BasicClient::new(oauth2::ClientId::new(self.client_id))
                .set_token_uri(token_url),
            http,
            refresh_token_field: self.refresh_token_field,
            scope: self.scope,
            state: Default::default(),
        })
    }
}

impl Refresher {
    /// The access token at `field`, refreshed when it is close to expiry.
    pub(super) async fn access_token(
        &self,
        path: &Path,
        field: &str,
        context: &commonware_runtime::tokio::Context,
    ) -> Result<String, FetchProviderError> {
        let mut state = self.state.lock().await;
        let now = context.current();
        let mut object = None;
        if state.token.is_none() {
            // A JWT left in the file by an earlier refresh is used until it expires.
            let read = read_credential(path.to_owned()).await?;
            state.token = text_field(&read, field)
                .and_then(|token| Some((token.to_owned(), jwt_expiry(token)?)));
            object = Some(read);
        }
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
        state.failed = Some(now);
        let mut object = match object {
            Some(object) => object,
            None => read_credential(path.to_owned()).await?,
        };
        // Both fields must exist before a rotation that has to be written back.
        let (Some(_), Some(refresh_token)) = (
            text_field(&object, field),
            text_field(&object, &self.refresh_token_field),
        ) else {
            return Err(fault("credential field unavailable"));
        };
        let refresh_token = oauth2::RefreshToken::new(refresh_token.to_owned());
        let mut request = self.oauth.exchange_refresh_token(&refresh_token);
        if let Some(scope) = &self.scope {
            request = request.add_scope(oauth2::Scope::new(scope.clone()));
        }
        let response = request
            .request_async(self)
            .await
            .map_err(|_| fault("token refresh failed"))?;
        let token = response.access_token().secret().clone();
        let expiry = match response.expires_in() {
            Some(lifetime) => now + lifetime,
            None => jwt_expiry(&token).ok_or_else(|| fault("token expiry unavailable"))?,
        };
        set_field(&mut object, field, &token)?;
        if let Some(rotated) = response.refresh_token() {
            set_field(&mut object, &self.refresh_token_field, rotated.secret())?;
        }
        let bytes =
            serde_json::to_vec_pretty(&object).map_err(|_| fault("credential write failed"))?;
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            hellas_private::write_secret_file(&path, ".tmp", &bytes)
        })
        .await
        .map_err(|_| fault("credential write failed"))?
        .map_err(|_| fault("credential write failed"))?;
        state.failed = None;
        state.token = Some((token.clone(), expiry));
        Ok(token)
    }

    async fn send(
        &self,
        request: oauth2::HttpRequest,
    ) -> Result<oauth2::HttpResponse, FetchProviderError> {
        let request = request
            .try_into()
            .map_err(|_| fault("invalid token request"))?;
        let response = self
            .http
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
}

/// Token requests go through the hardened client above.
impl<'c> oauth2::AsyncHttpClient<'c> for Refresher {
    type Error = FetchProviderError;
    type Future = std::pin::Pin<
        Box<dyn Future<Output = Result<oauth2::HttpResponse, FetchProviderError>> + Send + 'c>,
    >;
    fn call(&'c self, request: oauth2::HttpRequest) -> Self::Future {
        Box::pin(self.send(request))
    }
}

fn set_field(
    object: &mut serde_json::Value,
    field: &str,
    value: &str,
) -> Result<(), FetchProviderError> {
    let slot = if field.starts_with('/') {
        object.pointer_mut(field)
    } else {
        object.get_mut(field)
    };
    *slot.ok_or_else(|| fault("credential field unavailable"))? = value.into();
    Ok(())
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

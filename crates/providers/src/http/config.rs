//! Operator-owned credential scopes reference environment variables the
//! operator names, one-line key files, secret stores or a Hellas sign-in.
//! Only a document that redacts it, such as the daemon's, carries a literal
//! secret.
use super::{HttpCredential, HttpEgressPolicy, HttpFetchProvider};
use hellas_executor::{FetchProviderError, FetchRouteEntry};
use hellas_private::Zeroizing;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProviderConfig {
    /// Maximum wait for final headers or the next response chunk. Defaults to 600 seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silence_timeout_seconds: Option<std::num::NonZeroU32>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub plain_http_hosts: Vec<String>,
    #[serde(default)]
    pub allow_private_addresses: bool,
    #[serde(default)]
    pub credentials: Vec<HttpCredentialConfig>,
}

/// The value of one header that signed operations at `origin` replace.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpCredentialConfig {
    pub origin: String,
    /// Defaults to public WebPKI. Private roots must be explicitly operator-owned.
    #[serde(default)]
    pub trust_roots: Option<hellas_fetch::HttpTrustRoots>,
    pub header_name: String,
    #[serde(flatten)]
    pub source: HttpSecretConfig,
}

/// The start of the error that refuses a credential field Hellas no longer reads.
pub const RETIRED: &str = "retired credential field";

pub(super) fn retired(field: &str) -> String {
    format!(
        "{RETIRED} `{field}`: Hellas does not read other tools' login files; sign in with `hellas upstreams login` or name a one-line `key_file`"
    )
}

/// The one operator-owned credential source used by HTTP routes, Fetch
/// upstreams and provisioning.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "SecretFields")]
pub struct HttpSecretConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// An environment variable the operator names, such as one a CI runner
    /// or systemd `EnvironmentFile` sets for this process.
    pub secret_env: Option<String>,
    pub secret_store: Option<HttpSecretStore>,
    /// A private file holding the key on one line, written by the operator.
    /// It is re-read whenever it is replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    pub oauth: Option<super::OAuthLogin>,
    #[serde(default)]
    pub prefix: String,
}

/// The accepted fields, plus the login-file fields they replaced so that an
/// old configuration is refused by name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretFields {
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    secret_env: Option<String>,
    #[serde(default)]
    secret_store: Option<HttpSecretStore>,
    #[serde(default)]
    key_file: Option<PathBuf>,
    #[serde(default)]
    oauth: Option<serde_json::Value>,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    secret_file: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    secret_field: Option<serde::de::IgnoredAny>,
}

impl TryFrom<SecretFields> for HttpSecretConfig {
    type Error = String;
    fn try_from(fields: SecretFields) -> Result<Self, String> {
        for (name, present) in [
            ("secret_file", fields.secret_file.is_some()),
            ("secret_field", fields.secret_field.is_some()),
        ] {
            if present {
                return Err(retired(name));
            }
        }
        Ok(Self {
            secret: fields.secret,
            secret_env: fields.secret_env,
            secret_store: fields.secret_store,
            key_file: fields.key_file,
            oauth: fields
                .oauth
                .map(serde_json::from_value)
                .transpose()
                .map_err(|error| format!("oauth: {error}"))?,
            prefix: fields.prefix,
        })
    }
}

impl HttpSecretConfig {
    /// A literal key sent as `Bearer KEY`.
    pub fn bearer(key: String) -> Self {
        Self {
            secret: Some(key),
            prefix: "Bearer ".into(),
            ..Default::default()
        }
    }

    /// A one-line key file sent as `Bearer KEY`, re-read when it is replaced.
    pub fn bearer_file(path: PathBuf) -> Self {
        Self {
            key_file: Some(path),
            prefix: "Bearer ".into(),
            ..Default::default()
        }
    }
}

/// A reference, never a secret value. Headless files require explicit selection.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum HttpSecretStore {
    Native {
        service: String,
        key: String,
    },
    HeadlessFiles {
        directory: PathBuf,
        service: String,
        key: String,
    },
}
impl HttpSecretStore {
    /// Native service names start with `hellas`, so no other app's entry is read.
    fn into_entry(self) -> Result<(hellas_private::SecretStore, String), FetchProviderError> {
        let (store, key) = match self {
            Self::Native { service, .. } if !service.starts_with("hellas") => {
                return Err(super::fault(
                    "native secret store service must start with hellas",
                ));
            }
            Self::Native { service, key } => (hellas_private::SecretStore::native(service), key),
            Self::HeadlessFiles {
                directory,
                service,
                key,
            } => (
                hellas_private::SecretStore::headless_files(directory, service),
                key,
            ),
        };
        let store = store.map_err(|_| super::fault("invalid secret store reference"))?;
        store
            .validate_key(&key)
            .map_err(|_| super::fault("invalid secret store key"))?;
        Ok((store, key))
    }
}

#[derive(Clone)]
pub enum HttpSecret {
    Value(String),
    Store {
        store: hellas_private::SecretStore,
        key: String,
        prefix: String,
    },
    File {
        file: Arc<hellas_private::KeyFile>,
        prefix: String,
    },
    OAuth {
        refresher: Arc<super::oauth::Refresher>,
        binding: super::oauth::Binding,
        prefix: String,
    },
}

impl From<String> for HttpSecret {
    fn from(value: String) -> Self {
        Self::Value(value)
    }
}
impl From<&str> for HttpSecret {
    fn from(value: &str) -> Self {
        Self::Value(value.into())
    }
}

impl HttpSecret {
    /// The header value now, refreshing a token that expires soon.
    pub async fn resolve(
        &self,
        context: &commonware_runtime::tokio::Context,
    ) -> Result<Zeroizing<String>, FetchProviderError> {
        match self {
            Self::Value(value) => Ok(Zeroizing::new(value.clone())),
            Self::Store { store, key, prefix } => {
                let store = store.clone();
                let key = key.clone();
                let bytes = tokio::task::spawn_blocking(move || store.get(&key))
                    .await
                    .map_err(|_| super::fault("secret store reader failed"))?
                    .map_err(|_| super::fault("secret store unavailable or access denied"))?
                    .ok_or_else(|| super::fault("secret store entry unavailable"))?;
                let secret = std::str::from_utf8(&bytes)
                    .ok()
                    .filter(|secret| !secret.is_empty())
                    .ok_or_else(|| super::fault("secret store entry must be nonempty UTF-8"))?;
                Ok(Zeroizing::new(format!("{prefix}{secret}")))
            }
            Self::File { file, prefix } => {
                let file = file.clone();
                let key = tokio::task::spawn_blocking(move || file.read())
                    .await
                    .map_err(|_| super::fault("key file reader failed"))?
                    .map_err(|_| {
                        super::fault("key file unavailable, not private, or not one line")
                    })?;
                Ok(Zeroizing::new(format!("{prefix}{}", key.as_str())))
            }
            Self::OAuth {
                refresher,
                binding,
                prefix,
            } => Ok(Zeroizing::new(format!(
                "{prefix}{}",
                refresher.access_token(binding, context).await?.as_str()
            ))),
        }
    }
}

impl HttpSecretConfig {
    pub fn into_secret(self) -> Result<HttpSecret, FetchProviderError> {
        let secret = match (
            self.secret,
            self.secret_env,
            self.secret_store,
            self.key_file,
            self.oauth,
        ) {
            (Some(secret), None, None, None, None) => {
                if secret.is_empty() {
                    return Err(super::fault("account secret is empty"));
                }
                HttpSecret::Value(format!("{}{secret}", self.prefix))
            }
            (None, Some(name), None, None, None) => {
                let secret = std::env::var(name).map_err(|_| {
                    super::fault("account secret environment variable is unavailable")
                })?;
                if secret.is_empty() {
                    return Err(super::fault("account secret is empty"));
                }
                HttpSecret::Value(format!("{}{secret}", self.prefix))
            }
            (None, None, Some(reference), None, None) => {
                let (store, key) = reference.into_entry()?;
                HttpSecret::Store {
                    store,
                    key,
                    prefix: self.prefix,
                }
            }
            (None, None, None, Some(path), None) => HttpSecret::File {
                file: Arc::new(hellas_private::KeyFile::new(path)),
                prefix: self.prefix,
            },
            (None, None, None, None, Some(login)) => login.secret(self.prefix)?,
            _ => {
                return Err(super::fault(
                    "configure exactly one of secret, secret_env, secret_store, key_file or oauth",
                ));
            }
        };
        Ok(secret)
    }
}

impl HttpProviderConfig {
    pub fn into_entry(
        self,
        context: commonware_runtime::tokio::Context,
    ) -> Result<FetchRouteEntry, FetchProviderError> {
        Ok(self.into_entries(context)?.swap_remove(0))
    }

    /// Build entries for every supported HTTP adaptor version (`http-0.0.4`
    /// and legacy `http-0.0.3`), sharing one connection pool and credentials.
    pub fn into_entries(
        self,
        context: commonware_runtime::tokio::Context,
    ) -> Result<Vec<FetchRouteEntry>, FetchProviderError> {
        let mut credentials = Vec::new();
        for config in self.credentials {
            let header_value = config.source.into_secret()?;
            credentials.push(HttpCredential {
                origin: config.origin,
                trust_roots: config
                    .trust_roots
                    .unwrap_or(hellas_fetch::HttpTrustRoots::WebPki),
                header_name: config.header_name,
                header_value,
            });
        }
        let current = HttpFetchProvider::new(
            HttpEgressPolicy {
                allowed_hosts: self.allowed_hosts,
                plain_http_hosts: self.plain_http_hosts,
                allow_private_addresses: self.allow_private_addresses,
            },
            credentials,
            context,
        )?
        .with_silence_timeout_seconds(self.silence_timeout_seconds);
        [
            hellas_fetch::HttpAdaptorVersion::V0_0_4,
            hellas_fetch::HttpAdaptorVersion::V0_0_3,
        ]
        .into_iter()
        .map(|version| {
            let provider = current.with_adaptor_version(version)?;
            let factory = super::HttpFetchAdaptorFactory::new_for(version)
                .map_err(|_| super::fault("invalid HTTP execution contract"))?;
            FetchRouteEntry::new(std::sync::Arc::new(provider), std::sync::Arc::new(factory))
                .map_err(|_| super::fault("invalid HTTP Fetch route"))
        })
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn store_credentials_resolve_rotation_and_refuse_invalid_values() {
        let directory = tempfile::tempdir().unwrap();
        hellas_private::restrict_directory(directory.path()).unwrap();
        let store =
            hellas_private::SecretStore::headless_files(directory.path().into(), "http-test")
                .unwrap();
        let value = serde_json::json!({"secret_store": {"backend":"headless_files", "directory":directory.path(), "service":"http-test", "key":"token"}, "prefix":"Bearer "});
        let source = serde_json::from_value::<HttpSecretConfig>(value.clone())
            .unwrap()
            .into_secret()
            .unwrap();
        let context = hellas_channel::test_support::context();
        assert!(source.resolve(&context).await.is_err());
        for token in ["first", "rotated"] {
            store.set("token", token.as_bytes()).unwrap();
            assert_eq!(
                source.resolve(&context).await.unwrap().as_str(),
                format!("Bearer {token}")
            );
        }
        for invalid in [b"".as_slice(), b"\xffPRIVATE-PAYLOAD".as_slice()] {
            store.set("token", invalid).unwrap();
            let error = source.resolve(&context).await.unwrap_err().to_string();
            assert!(!error.contains("PRIVATE-PAYLOAD"));
        }
        store.delete("token").unwrap();
        assert!(source.resolve(&context).await.is_err());
        for (name, extra) in [
            ("secret_env", serde_json::json!("IGNORED")),
            ("key_file", serde_json::json!("ignored")),
            ("secret", serde_json::json!("literal")),
            ("oauth", serde_json::json!({"login":"xai","account":"work"})),
        ] {
            let mut ambiguous = value.clone();
            ambiguous[name] = extra;
            assert!(
                serde_json::from_value::<HttpSecretConfig>(ambiguous)
                    .unwrap()
                    .into_secret()
                    .is_err()
            );
        }
        let mut unknown = value;
        unknown["secret_store"]["fallback"] = serde_json::json!(true);
        assert!(serde_json::from_value::<HttpSecretConfig>(unknown).is_err());
        for (service, accepted) in [("hellas-gate", true), ("other-app", false)] {
            let native = serde_json::json!({"secret_store": {"backend":"native", "service":service, "key":"token"}});
            let config = serde_json::from_value::<HttpSecretConfig>(native).unwrap();
            assert_eq!(config.into_secret().is_ok(), accepted, "{service}");
        }
    }

    #[tokio::test]
    #[ignore = "requires an explicitly prepared disposable native secret-store session"]
    async fn native_store_source_resolves_on_current_thread_runtime() {
        let service = std::env::var("HELLAS_SECRET_TEST_SERVICE").unwrap();
        assert!(service.starts_with("hellas-secret-test-"));
        let store = hellas_private::SecretStore::native(&service).unwrap();
        let writer = store.clone();
        tokio::task::spawn_blocking(move || writer.set("http-token", b"native-token"))
            .await
            .unwrap()
            .unwrap();
        let source = serde_json::from_value::<HttpSecretConfig>(serde_json::json!({"secret_store":{"backend":"native","service":service,"key":"http-token"},"prefix":"Bearer "})).unwrap().into_secret().unwrap();
        let result = source
            .resolve(&hellas_channel::test_support::context())
            .await;
        tokio::task::spawn_blocking(move || store.delete("http-token"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.unwrap().as_str(), "Bearer native-token");
    }

    #[test]
    fn flattened_source_preserves_http_scope_and_rejects_ambiguous_sources() {
        let value = serde_json::json!({
            "origin":"https://example.com", "header_name":"authorization",
            "key_file":"account.key", "prefix":"Bearer "
        });
        let config: HttpCredentialConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(config.origin, "https://example.com");
        assert!(matches!(
            config.source.into_secret().unwrap(),
            HttpSecret::File { .. }
        ));
        let mut unknown = value.clone();
        unknown["implicit_fallback"] = serde_json::json!(true);
        assert!(serde_json::from_value::<HttpCredentialConfig>(unknown).is_err());
        let mut ambiguous = value;
        ambiguous["secret_env"] = serde_json::json!("EXPLICIT_ACCOUNT_TOKEN");
        let config: HttpCredentialConfig = serde_json::from_value(ambiguous).unwrap();
        assert!(config.source.into_secret().is_err());
        let missing: HttpSecretConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(missing.into_secret().is_err());
    }

    #[test]
    fn login_file_fields_are_refused_by_name() {
        for (old, field) in [
            (
                serde_json::json!({"secret_file":"/private/auth.json","secret_field":"/tokens/access_token","oauth":{"token_url":"https://auth.example/token","client_id":"id","refresh_token_field":"refresh"}}),
                "`secret_file`",
            ),
            (serde_json::json!({"secret_field":"key"}), "`secret_field`"),
            (
                serde_json::json!({"oauth":{"login":"xai","token_url":"https://auth.x.ai/oauth2/token"}}),
                "`oauth.token_url`",
            ),
        ] {
            let error = serde_json::from_value::<HttpSecretConfig>(old)
                .unwrap_err()
                .to_string();
            assert!(error.contains(RETIRED) && error.contains(field), "{error}");
            assert!(error.contains("hellas upstreams login") && error.contains("key_file"));
        }
        let login: HttpSecretConfig = serde_json::from_value(
            serde_json::json!({"oauth":{"login":"openai","account":"codex"},"prefix":"Bearer "}),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&login).unwrap()["oauth"],
            serde_json::json!({"login":"openai","account":"codex"})
        );
        assert!(matches!(
            login.into_secret().unwrap(),
            HttpSecret::OAuth { .. }
        ));
        let unnamed: HttpSecretConfig =
            serde_json::from_value(serde_json::json!({"oauth":{"login":"xai"}})).unwrap();
        assert!(unnamed.into_secret().is_err());
    }

    #[tokio::test]
    async fn key_files_follow_atomic_rotation_and_reject_missing_or_public_keys() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.key");
        let source = HttpSecretConfig::bearer_file(path.clone())
            .into_secret()
            .unwrap();
        let context = hellas_channel::test_support::context();
        assert!(source.resolve(&context).await.is_err());
        for value in ["first", "rotated"] {
            hellas_private::write_secret_file(&path, ".tmp", format!("{value}\n").as_bytes())
                .unwrap();
            assert_eq!(
                source.resolve(&context).await.unwrap().as_str(),
                format!("Bearer {value}")
            );
        }
        hellas_private::write_secret_file(&path, ".tmp", b"DO-NOT-LEAK\nsecond line").unwrap();
        let error = source.resolve(&context).await.unwrap_err().to_string();
        assert!(!error.contains("DO-NOT-LEAK"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            hellas_private::write_secret_file(&path, ".tmp", b"public").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(source.resolve(&context).await.is_err());
        }
    }
}

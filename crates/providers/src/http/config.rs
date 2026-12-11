//! Operator-owned credential scopes reference environment variables, private
//! credential files or secret stores. Only a document that redacts it, such as
//! the daemon's, carries a literal secret.
use super::{HttpCredential, HttpEgressPolicy, HttpFetchProvider};
use hellas_executor::{FetchProviderError, FetchRouteEntry, FetchRoutePolicy};
use serde::{Deserialize, Serialize};
use std::{io::Read, path::PathBuf, sync::Arc};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProviderConfig {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub plain_http_hosts: Vec<String>,
    #[serde(default)]
    pub allow_private_addresses: bool,
    #[serde(default)]
    pub credentials: Vec<HttpCredentialConfig>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpCredentialConfig {
    pub allowed_origins: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub allowed_methods: Vec<String>,
    /// Defaults to public WebPKI. Private roots must be explicitly operator-owned.
    #[serde(default)]
    pub trust_roots: Option<hellas_fetch::HttpTrustRoots>,
    pub header_name: String,
    #[serde(flatten)]
    pub source: HttpSecretConfig,
}

/// The one operator-owned credential source used by HTTP routes, Fetch
/// upstreams and provisioning.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSecretConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub secret_env: Option<String>,
    pub secret_store: Option<HttpSecretStore>,
    /// A private JSON credential file maintained by the account's login tool.
    pub secret_file: Option<PathBuf>,
    pub secret_field: Option<String>,
    pub oauth: Option<super::OAuthRefresh>,
    #[serde(default)]
    pub prefix: String,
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
    fn into_entry(self) -> Result<(hellas_private::SecretStore, String), FetchProviderError> {
        let (store, key) = match self {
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
    JsonFile {
        path: PathBuf,
        field: String,
        prefix: String,
        oauth: Option<Arc<super::oauth::Refresher>>,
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
    ) -> Result<String, FetchProviderError> {
        match self {
            Self::Value(value) => Ok(value.clone()),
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
                Ok(format!("{prefix}{secret}"))
            }
            Self::JsonFile {
                path,
                field,
                prefix,
                oauth,
            } => {
                let secret = match oauth {
                    Some(oauth) => oauth.access_token(path, field, context).await?,
                    None => text_field(&read_credential(path.clone()).await?, field)
                        .ok_or_else(|| super::fault("credential field unavailable"))?
                        .to_owned(),
                };
                Ok(format!("{prefix}{secret}"))
            }
        }
    }
}

/// A nonempty string at a top-level key or JSON pointer.
pub(super) fn text_field<'a>(object: &'a serde_json::Value, field: &str) -> Option<&'a str> {
    if field.starts_with('/') {
        object.pointer(field)
    } else {
        object.get(field)
    }
    .and_then(serde_json::Value::as_str)
    .filter(|text| !text.is_empty())
}

pub(super) async fn read_credential(
    path: PathBuf,
) -> Result<serde_json::Value, FetchProviderError> {
    tokio::task::spawn_blocking(move || {
        let file = hellas_private::open_nofollow(&path)
            .map_err(|_| super::fault("credential file unavailable"))?;
        if !hellas_private::is_private(&file).unwrap_or(false) {
            return Err(super::fault("credential file must be owner-only"));
        }
        let mut bytes = Vec::new();
        file.take(65537)
            .read_to_end(&mut bytes)
            .map_err(|_| super::fault("credential file read failed"))?;
        if bytes.len() > 65536 {
            return Err(super::fault("credential file exceeds limit"));
        }
        let object: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| super::fault("credential file is not JSON"))?;
        Ok(object)
    })
    .await
    .map_err(|_| super::fault("credential loader failed"))?
}

impl HttpSecretConfig {
    pub fn into_secret(self) -> Result<HttpSecret, FetchProviderError> {
        let secret = match (
            self.secret,
            self.secret_env,
            self.secret_file,
            self.secret_field,
            self.secret_store,
        ) {
            (Some(secret), None, None, None, None) if self.oauth.is_none() => {
                if secret.is_empty() {
                    return Err(super::fault("account secret is empty"));
                }
                HttpSecret::Value(format!("{}{secret}", self.prefix))
            }
            (None, Some(name), None, None, None) if self.oauth.is_none() => {
                let secret = std::env::var(name).map_err(|_| {
                    super::fault("account secret environment variable is unavailable")
                })?;
                if secret.is_empty() {
                    return Err(super::fault("account secret is empty"));
                }
                HttpSecret::Value(format!("{}{secret}", self.prefix))
            }
            (None, None, Some(path), Some(field), None) if !field.is_empty() => {
                HttpSecret::JsonFile {
                    path,
                    field,
                    prefix: self.prefix,
                    oauth: self
                        .oauth
                        .map(|oauth| oauth.refresher().map(Arc::new))
                        .transpose()?,
                }
            }
            (None, None, None, None, Some(reference)) if self.oauth.is_none() => {
                let (store, key) = reference.into_entry()?;
                HttpSecret::Store {
                    store,
                    key,
                    prefix: self.prefix,
                }
            }
            _ => {
                return Err(super::fault(
                    "configure exactly one of secret, secret_env, secret_file with secret_field, or secret_store",
                ));
            }
        };
        Ok(secret)
    }
}

impl HttpProviderConfig {
    pub fn into_entry(
        self,
        capabilities: FetchRoutePolicy,
        context: commonware_runtime::tokio::Context,
    ) -> Result<FetchRouteEntry, FetchProviderError> {
        let mut credentials = Vec::new();
        for config in self.credentials {
            let header_value = config.source.into_secret()?;
            credentials.push(HttpCredential {
                allowed_origins: config.allowed_origins,
                allowed_paths: config.allowed_paths,
                allowed_methods: config.allowed_methods,
                trust_roots: config
                    .trust_roots
                    .unwrap_or(hellas_fetch::HttpTrustRoots::WebPki),
                header_name: config.header_name,
                header_value,
            });
        }
        let provider = HttpFetchProvider::new(
            HttpEgressPolicy {
                allowed_hosts: self.allowed_hosts,
                plain_http_hosts: self.plain_http_hosts,
                allow_private_addresses: self.allow_private_addresses,
            },
            credentials,
            context,
        )?;
        FetchRouteEntry::new(
            std::sync::Arc::new(provider),
            std::sync::Arc::new(
                super::HttpFetchAdaptorFactory::new()
                    .map_err(|_| super::fault("invalid HTTP execution contract"))?,
            ),
            capabilities,
        )
        .map_err(|_| super::fault("invalid HTTP Fetch route"))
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
                source.resolve(&context).await.unwrap(),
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
            ("secret_file", serde_json::json!("ignored")),
            ("secret_field", serde_json::json!("token")),
            ("secret", serde_json::json!("literal")),
            (
                "oauth",
                serde_json::json!({"token_url":"https://example.com/token","client_id":"id","refresh_token_field":"refresh"}),
            ),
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
        assert_eq!(result.unwrap(), "Bearer native-token");
    }

    #[test]
    fn flattened_source_preserves_http_scope_and_rejects_ambiguous_sources() {
        let value = serde_json::json!({
            "allowed_origins":["https://example.com"], "allowed_paths":["/exact"],
            "allowed_methods":["POST"], "header_name":"authorization",
            "secret_file":"account.json", "secret_field":"token", "prefix":"Bearer "
        });
        let config: HttpCredentialConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(config.allowed_paths, ["/exact"]);
        assert!(matches!(
            config.source.into_secret().unwrap(),
            HttpSecret::JsonFile { .. }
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

    #[tokio::test]
    async fn nested_file_credentials_follow_rotation_and_reject_missing_fields() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.json");
        let source = HttpSecret::JsonFile {
            path: path.clone(),
            field: "/tokens/access_token".into(),
            prefix: "Bearer ".into(),
            oauth: None,
        };
        let context = hellas_channel::test_support::context();
        for token in ["first", "rotated"] {
            hellas_private::write_atomically(
                &path,
                ".tmp",
                &serde_json::to_vec(&serde_json::json!({"tokens":{"access_token":token}})).unwrap(),
            )
            .unwrap();
            assert_eq!(
                source.resolve(&context).await.unwrap(),
                format!("Bearer {token}")
            );
        }
        hellas_private::write_atomically(
            &path,
            ".tmp",
            b"{\"tokens\":{\"refresh_token\":\"private\"}}",
        )
        .unwrap();
        assert!(source.resolve(&context).await.is_err());
    }

    #[tokio::test]
    async fn file_credentials_follow_atomic_rotation_and_reject_missing_or_public_secrets() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("account.json");
        let source = HttpSecret::JsonFile {
            path: path.clone(),
            field: "access_token".into(),
            prefix: "Bearer ".into(),
            oauth: None,
        };
        let context = hellas_channel::test_support::context();
        assert!(source.resolve(&context).await.is_err());
        for value in ["first", "rotated"] {
            hellas_private::write_atomically(
                &path,
                ".tmp",
                &serde_json::to_vec(&serde_json::json!({"access_token":value})).unwrap(),
            )
            .unwrap();
            assert_eq!(
                source.resolve(&context).await.unwrap(),
                format!("Bearer {value}")
            );
        }
        hellas_private::write_atomically(&path, ".tmp", b"{\"refresh_token\":\"DO-NOT-LEAK\"}")
            .unwrap();
        let error = source.resolve(&context).await.unwrap_err().to_string();
        assert!(!error.contains("DO-NOT-LEAK"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(source.resolve(&context).await.is_err());
        }
    }
}

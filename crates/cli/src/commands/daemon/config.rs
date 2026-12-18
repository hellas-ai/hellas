//! TOML and foreground shorthand compile into the same daemon document.
use super::*;
use hellas_channel::model::paid_policy::PaidPolicy;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upstream {
    url: String,
    #[serde(default)]
    key_file: Option<PathBuf>,
    #[serde(flatten)]
    source: hellas_providers::HttpSecretConfig,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    #[serde(flatten)]
    pub document: Document,
    #[serde(default)]
    models: Vec<String>,
    #[serde(default)]
    upstreams: std::collections::BTreeMap<String, Upstream>,
    #[serde(default)]
    pub paid_policy: Option<serde_json::Value>,
}

// Expand only owner configuration. The journal and wire policy still contain
// ordinary exact Compute rules and never interpret paths sent by a peer.
fn owner_paid_policy(mut value: serde_json::Value, document: &Document) -> Result<PaidPolicy> {
    use hellas_rpc::protocol::invocation::{Admission, policy::MAX_POLICY_BYTES};
    if let Some(rules) = value
        .pointer_mut("/invocation_policy/admissions")
        .and_then(|v| v.as_array_mut())
    {
        for entry in std::mem::take(rules) {
            let Some(path) = entry.get("precompiled") else {
                rules.push(entry);
                continue;
            };
            let root = Path::new(path.as_str().context("expected a precompiled store path")?);
            ensure!(
                entry == serde_json::json!({"kind":"compute","precompiled":root}),
                "unexpected fields in precompiled admission"
            );
            ensure!(
                document
                    .execution
                    .native
                    .as_ref()
                    .is_some_and(|native| native.stores.iter().any(|store| store == root)),
                "precompiled admission {} is not in execution.native.stores",
                root.display()
            );
            let path = root.join("admissions.json");
            let bytes = crate::commands::read_bounded_regular_file(
                &path,
                "precompiled admissions",
                MAX_POLICY_BYTES,
            )?;
            let admissions: Vec<Admission> = serde_json::from_slice(&bytes)
                .with_context(|| format!("invalid admissions in {}", path.display()))?;
            ensure!(
                !admissions.is_empty(),
                "empty admissions in {}",
                path.display()
            );
            for admission in admissions {
                ensure!(
                    matches!(&admission, Admission::Compute(rule) if rule.program.is_some() && rule.evaluator.is_some() && rule.model.is_some()),
                    "expected exact Compute admissions in {}",
                    path.display()
                );
                rules.push(serde_json::to_value(admission)?);
            }
        }
    }
    Ok(hellas_channel::model::paid_policy::deserialize_owner_config(value)?)
}

impl Config {
    pub fn gateway(
        models: Vec<String>,
        upstreams: Vec<String>,
        bind: Option<std::net::SocketAddr>,
        require_auth: bool,
    ) -> Result<Self> {
        let mut document = Document::default();
        let bind = bind.unwrap_or_else(|| "127.0.0.1:8080".parse().unwrap());
        document.listeners.insert(
            "api".into(),
            Listener::Http {
                bind,
                zdr: true,
                // A loopback-only ad hoc gateway admits local callers without
                // a bearer; any other bind always requires one.
                require_auth: require_auth || !bind.ip().is_loopback(),
            },
        );
        let mut named = std::collections::BTreeMap::new();
        for upstream in upstreams {
            let (definition, key_file) = upstream
                .rsplit_once(",key-file=")
                .context("upstream is NAME=HTTPS_API_URL,key-file=PATH")?;
            let (name, url) = definition
                .split_once('=')
                .context("upstream is NAME=HTTPS_API_URL,key-file=PATH")?;
            ensure!(
                named
                    .insert(
                        name.into(),
                        Upstream {
                            url: url.into(),
                            key_file: Some(key_file.into()),
                            source: Default::default(),
                        }
                    )
                    .is_none(),
                "duplicate upstream {name}"
            );
        }
        Ok(Self {
            document,
            models,
            upstreams: named,
            paid_policy: None,
        })
    }

    pub fn upstream_login(mut self, name: &str) -> Result<hellas_providers::OAuthLogin> {
        let upstream = self
            .upstreams
            .remove(name)
            .with_context(|| format!("the configuration has no [upstreams.{name}]"))?;
        let mut oauth = upstream
            .source
            .oauth
            .with_context(|| format!("[upstreams.{name}] sets no oauth sign-in"))?;
        oauth.account.get_or_insert_with(|| name.into());
        Ok(oauth)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes = hellas_private::read_bounded_regular_file(path, 512 * 1024)?;
        Self::parse(std::str::from_utf8(&bytes)?)
            .with_context(|| format!("configuration {}", path.display()))
    }
    fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).map_err(|error: toml::de::Error| {
            let message = error.message();
            let cause = if message.starts_with(hellas_providers::RETIRED) {
                message.trim_end().to_owned()
            } else if let Some((_, expected)) = message.split_once(", expected ") {
                format!("configuration schema: expected {expected}")
            } else if message.starts_with("missing field `") {
                format!("configuration schema: {message}")
            } else {
                "unknown configuration field or invalid TOML syntax".into()
            };
            let location = error
                .span()
                .map(|span| {
                    let prefix = &text.as_bytes()[..span.start.min(text.len())];
                    let line = prefix.iter().filter(|byte| **byte == b'\n').count() + 1;
                    let column = prefix
                        .iter()
                        .rposition(|byte| *byte == b'\n')
                        .map_or(prefix.len() + 1, |newline| prefix.len() - newline);
                    format!(
                        " at line {line}, column {column} (bytes {}..{})",
                        span.start, span.end
                    )
                })
                .unwrap_or_default();
            anyhow::anyhow!("{cause}{location}")
        })?;
        Ok(config)
    }
    pub async fn resolve(
        self,
        context: &ModelContext,
        offers: Option<&Options>,
        keys: Keys,
    ) -> Result<(Document, Option<PaidPolicy>)> {
        let mut document = self.document;
        let paid_policy = self
            .paid_policy
            .map(|value| owner_paid_policy(value, &document))
            .transpose()?;
        for route in &mut document.routes {
            if let Presentation::Model { package, .. }
            | Presentation::Speech {
                target: hellas_gateway::SpeechTarget::Native { package, .. },
                ..
            } = &mut route.presentation
            {
                *package = context.revisions.pin_spec(package).await?;
            }
        }
        for resource in &mut document.resources {
            if let hellas_sdk::daemon_config::ResourceKind::Model { package, .. } =
                &mut resource.kind
            {
                *package = context.revisions.pin_spec(package).await?;
            }
        }
        for (name, upstream) in self.upstreams {
            expand_upstream(
                &mut document,
                &name,
                &upstream.url,
                upstream.key_file.as_deref(),
                upstream.source,
                keys,
            )?;
        }
        for model in self.models {
            context.add(&mut document, &model, offers).await?;
        }
        document.validate().map_err(anyhow::Error::from_boxed)?;
        Ok((document, paid_policy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paid_policy_expands_only_installed_exact_programs() -> Result<()> {
        use serde_json::json;
        let root = tempfile::tempdir()?;
        let recipe: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../docs/examples/faucet-provider.json"
        ))?;
        let mut policy = recipe["SetPaidPolicy"]["policy"].clone();
        let rule = json!({
            "kind":"compute", "evaluator":"hellas/test", "program":"23".repeat(32),
            "model":"45".repeat(32), "pure_setup_entries":["prepare"]
        });
        let admissions = root.path().join("admissions.json");
        std::fs::write(&admissions, serde_json::to_vec(&[&rule])?)?;
        policy["invocation_policy"]["admissions"] = json!([{
            "kind":"compute","precompiled":root.path()
        }]);
        let text = toml::to_string(&json!({
            "paid_policy":policy,
            "execution":{"native":{"compile":false,"stores":[root.path()]}}
        }))?;
        let config = Config::parse(&text)?;
        let value = config.paid_policy.unwrap();
        assert!(owner_paid_policy(value.clone(), &Document::default()).is_err());
        let expanded = owner_paid_policy(value.clone(), &config.document)?;
        assert_eq!(
            serde_json::to_value(&expanded.invocation_policy.admissions[0])?,
            rule
        );
        std::fs::write(admissions, r#"[{"kind":"compute"}]"#)?;
        assert!(owner_paid_policy(value, &config.document).is_err());
        Ok(())
    }

    #[test]
    fn paid_speech_backend_requires_capacity() {
        let entry = "[backends.speech]\nkind = 'paid'\nprovider = 'ENROLLMENT_ID@NODE_ID'\nmax_price = 20\n";
        assert!(Config::parse(entry).is_err());
        let config = Config::parse(&format!("{entry}max_in_flight = 1")).unwrap();
        assert_eq!(config.document.backends["speech"].max_in_flight.get(), 1);
    }

    #[tokio::test]
    async fn phonon_shorthand_and_toml_keep_the_same_companions_and_voices() -> Result<()> {
        let root = tempfile::tempdir()?;
        let model = root.path().join("english");
        let codec = root.path().join("codec");
        let voices = root.path().join("voices");
        for path in [&model, &codec, &voices] {
            std::fs::create_dir(path)?;
        }
        std::fs::write(model.join("tokenizer.5.0.0.json"), "{}")?;
        let mut context = super::super::tests::model_context(root.path());
        context.voices = vec!["Easton".into(), "Zoey".into()];
        let shorthand = format!(
            "{},codec={},voices={}",
            model.display(),
            codec.display(),
            voices.display()
        );
        let (flags, _) = Config::gateway(vec![shorthand], vec![], None, true)?
            .resolve(&context, None, Keys::Served)
            .await?;
        let config = format!(
            r#"
            [listeners.api]
            kind = "http"
            bind = "127.0.0.1:8080"
            [backends.local]
            kind = "local"
            max_in_flight = 8
            [[routes]]
            kind = "speech"
            backends = ["local"]
            model = "english"
            [routes.target]
            kind = "native"
            package = {{ model = "{}", codec = "{}", voices = "{}" }}
            voices = ["Easton", "Zoey"]
        "#,
            model.canonicalize().unwrap().display(),
            codec.canonicalize().unwrap().display(),
            voices.canonicalize().unwrap().display()
        );
        let (toml, _) = Config::parse(&config)?
            .resolve(&context, None, Keys::Served)
            .await?;
        assert!(toml == flags);
        assert_eq!(
            toml.routes[0].model_package().unwrap().1,
            &ModelSpec {
                model: model.canonicalize()?,
                codec: Some(codec.canonicalize()?),
                voices: Some(voices.canonicalize()?)
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn models_route_to_declared_paid_and_local_backends_without_hand_written_routes() {
        let root = tempfile::tempdir().unwrap();
        let context = super::super::tests::model_context(root.path());
        let model = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../client/src/model/whisper/mini")
            .canonicalize()
            .unwrap();
        let backends = "[listeners.api]\nkind = 'http'\nbind = '127.0.0.1:8080'\n\
             [backends.shop]\nkind = 'paid'\nmax_in_flight = 2\nprovider = 'ENROLLMENT_ID@NODE_ID'\nmax_price = 20\nevaluator = 'hellas/catena-test-hip-gfx1151'\n\
             [backends.gpu]\nkind = 'local'\nmax_in_flight = 1\n";
        let shorthand = format!(
            "models = ['{0}@shop', '{0}@gpu']\n{backends}",
            model.display()
        );
        let explicit = format!(
            "{backends}[[routes]]\nkind = 'model'\nbackends = ['shop', 'gpu']\nmodel = 'mini'\nmodality = 'transcription'\npackage = {{ model = '{}' }}\n",
            model.display()
        );
        let (shorthand, _) = Config::parse(&shorthand)
            .unwrap()
            .resolve(&context, None, Keys::Served)
            .await
            .unwrap();
        let (explicit, _) = Config::parse(&explicit)
            .unwrap()
            .resolve(&context, None, Keys::Served)
            .await
            .unwrap();
        assert!(shorthand == explicit);
        assert_eq!(shorthand.routes.len(), 1);
        assert!(!shorthand.backends.contains_key("local"));
        let error = Config::parse(&format!("models = ['remote-model@shop']\n{backends}"))
            .unwrap()
            .resolve(&context, None, Keys::Served)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("only a gateway"), "{error:#}");
    }

    #[tokio::test]
    async fn compilation_preserves_selection_and_matches_foreground_defaults() {
        let root = tempfile::tempdir().unwrap();
        let key = root.path().join("key");
        hellas_private::write_secret_file(&key, ".key", b"runtime-secret").unwrap();
        let context = super::super::tests::model_context(root.path());
        let shorthand = format!("remote=https://example.com/v1,key-file={}", key.display());
        let flags = Config::gateway(
            vec!["model@remote".into(), "second@remote".into()],
            vec![shorthand],
            None,
            true,
        )
        .unwrap()
        .resolve(&context, None, Keys::Served)
        .await
        .unwrap();
        let text = format!(
            "models = ['model@remote', 'second@remote']\n[listeners.api]\nkind = 'http'\nbind = '127.0.0.1:8080'\n[upstreams.remote]\nurl = 'https://example.com/v1'\nkey_file = '{}'\n",
            key.display()
        );
        let file = Config::parse(&text)
            .unwrap()
            .resolve(&context, None, Keys::Served)
            .await
            .unwrap();
        assert!(flags.0 == file.0);
        let selected = format!(
            "{text}\n[backends.local]\nkind = 'local'\nmax_in_flight = 1\n[listeners.work]\nkind = 'iroh'\nport = 0\nbackends = ['local']\n"
        );
        let file = Config::parse(&selected)
            .unwrap()
            .resolve(&context, None, Keys::Served)
            .await
            .unwrap();
        assert!(
            matches!(&file.0.listeners["work"], Listener::Iroh { backends, .. } if backends == &["local"])
        );
        assert!(Config::parse("unknown = true").is_err());
        let explicit =
            Config::parse(&text.replace("kind = 'http'", "kind = 'http'\nzdr = false")).unwrap();
        assert!(matches!(
            explicit.document.listeners["api"],
            Listener::Http { zdr: false, .. }
        ));
        let schema = Config::parse("models = 'private-key-material'")
            .err()
            .unwrap()
            .to_string();
        assert!(
            schema.contains("schema")
                && schema.contains("expected")
                && !schema.contains("private-key-material")
        );
        let error = Config::parse("models = [\n'private-key-material'\nBAD")
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("line")
                && error.contains("column")
                && !error.contains("private-key-material")
        );
    }

    #[tokio::test]
    async fn upstream_sources_share_the_provider_credential_and_redact_literals() {
        let root = tempfile::tempdir().unwrap();
        let key = root.path().join("key");
        hellas_private::write_secret_file(&key, ".key", b"literal-key").unwrap();
        let context = super::super::tests::model_context(root.path());
        let text = format!(
            "[upstreams.grok]\nurl = 'https://api.x.ai/v1'\nprefix = 'Bearer '\noauth = {{ login = 'xai', client_id = 'client' }}\n[upstreams.plain]\nurl = 'https://example.com/v1'\nkey_file = '{}'\n",
            key.display()
        );
        let source = |document: &Document, name: &str| {
            let BackendKind::Fetch {
                upstream: hellas_sdk::daemon_config::Upstream::Http { credentials, .. },
                ..
            } = &document.backends[name].kind
            else {
                panic!("HTTP upstream");
            };
            credentials[0].source.clone()
        };
        // A node serving the file reads the key file itself, on every request.
        let (served, _) = Config::parse(&text)
            .unwrap()
            .resolve(&context, None, Keys::Served)
            .await
            .unwrap();
        let (redacted, secrets) = served.redacted();
        let echo = serde_json::to_string(&redacted).unwrap();
        assert!(!echo.contains("literal-key") && secrets.0.is_empty());
        assert_eq!(
            source(&served, "plain").key_file.as_deref(),
            Some(key.as_path())
        );
        let oauth = source(&served, "grok").oauth.unwrap();
        assert_eq!(
            (oauth.login, oauth.account.as_deref()),
            (hellas_providers::LoginProvider::Xai, Some("grok"))
        );
        assert!(serde_json::from_str::<Document>(&echo).unwrap() == redacted);
        // A document sent to another node carries the key, redacted in its echo,
        // and cannot use a sign-in kept here.
        let error = Config::parse(&text)
            .unwrap()
            .resolve(&context, None, Keys::Sent)
            .await
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("sign-in kept on this machine"),
            "{error:#}"
        );
        let plain = &text[text.find("[upstreams.plain]").unwrap()..];
        let (sent, _) = Config::parse(plain)
            .unwrap()
            .resolve(&context, None, Keys::Sent)
            .await
            .unwrap();
        let (redacted, secrets) = sent.redacted();
        assert!(
            !serde_json::to_string(&redacted)
                .unwrap()
                .contains("literal-key")
        );
        assert_eq!(secrets.0["plain"]["0"], "literal-key");
        let both = format!("{text}secret_env = 'GROK_TOKEN'\n");
        let error = Config::parse(&both)
            .unwrap()
            .resolve(&context, None, Keys::Served)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("not both"), "{error:#}");
    }

    #[test]
    fn login_file_configurations_are_refused_by_name() {
        let old = "[upstreams.grok]\nurl = 'https://api.x.ai/v1'\nsecret_file = '/var/lib/hellas/grok.json'\nsecret_field = 'key'\nprefix = 'Bearer '\noauth = { token_url = 'https://auth.x.ai/oauth2/token', client_id = 'client', refresh_token_field = 'refresh_token' }\n";
        let error = Config::parse(old).err().unwrap().to_string();
        assert!(
            error.contains("`secret_file`")
                && error.contains("hellas upstreams login")
                && error.contains("key_file"),
            "{error}"
        );
    }
}

//! Versioned Fetch execution semantics, carried by resources and signed inputs.
//! A content hash authenticates these terms only after independent provider trust
//! checks. Descriptors never load code or authorize an unknown schema interpreter.

use super::value::{CanonicalDecodeError, CanonicalDecoder};
use crate::{Application, ContentId, DagCborEncoder, ProgramManifest};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

/// Maximum UTF-8 bytes in a signed Fetch route component.
pub const MAX_FETCH_ROUTE_COMPONENT_BYTES: usize = 256;

pub const FETCH_EVALUATOR: &str = "hellas/fetch-0.0.2";
const DOMAIN: &str = "hellas.fetch.contract.v1";
pub const MAX_FETCH_CONTRACT_BYTES: usize = 8 * 1024;

const HTTP_SCHEMA_V2: &str = "hellas.fetch.schema.http.v2";
const HTTP_SCHEMA_V3: &str = "hellas.fetch.schema.http.v3";
const JSON_SCHEMA_V2: &str = "http_v2";
const JSON_SCHEMA_V3: &str = "http_v3";

/// Exact `(cbor_schema, json_schema)` pair bound to a Fetch adaptor version.
///
/// `http-0.0.4` (`HTTP_ADAPTOR`) uses `http_v3` / `hellas.fetch.schema.http.v3`
/// so pre-upgrade `http_v2`-only nodes (`66528a61`) fail closed decoding a v4
/// contract or offer before funding, while `http-0.0.3` retains `http_v2` /
/// `hellas.fetch.schema.http.v2` byte-for-byte.
fn schema_for_adaptor(adaptor: &str) -> (&'static str, &'static str) {
    if adaptor == hellas_fetch::HTTP_ADAPTOR {
        (HTTP_SCHEMA_V3, JSON_SCHEMA_V3)
    } else {
        (HTTP_SCHEMA_V2, JSON_SCHEMA_V2)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchContract {
    application: Application,
    driver: String,
}

impl FetchContract {
    pub fn new(
        adaptor: impl Into<String>,
        driver: impl Into<String>,
    ) -> Result<Self, CanonicalDecodeError> {
        let application = Application::new(FETCH_EVALUATOR, adaptor)
            .map_err(|error| invalid(error.to_string()))?;
        let driver = driver.into();
        if driver.is_empty() || driver.len() > 1024 {
            return Err(invalid("Fetch driver identity must contain 1..=1024 bytes"));
        }
        Ok(Self {
            application,
            driver,
        })
    }

    /// The HTTP contract for the current adaptor version ([`hellas_fetch::HTTP_ADAPTOR`]).
    /// Its adaptor version covers the outcome table, the vendor profiles' error
    /// codes, the wire rules, and raw exchange-usage parsing, so buyer and
    /// seller classify an exchange alike exactly when their manifest ids match.
    pub fn http() -> Result<Self, CanonicalDecodeError> {
        Self::http_for(hellas_fetch::HttpAdaptorVersion::CURRENT)
    }

    /// Returns the first Fetch adaptor in `policy` whose contract is not this
    /// release's current HTTP Fetch contract ([`Self::http`]).
    pub fn legacy_in_policy(
        policy: &super::invocation::InvocationPolicy,
    ) -> Result<Option<&str>, CanonicalDecodeError> {
        let current = Self::http()?.manifest_id();
        Ok(policy.admissions.iter().find_map(|entry| match entry {
            super::invocation::Admission::Fetch { admission }
                if admission.contract.manifest_id() != current =>
            {
                Some(admission.contract.adaptor())
            }
            _ => None,
        }))
    }

    /// The HTTP contract for a specific supported adaptor version (e.g., to
    /// reproduce or verify legacy `"http-0.0.3"` contracts alongside current
    /// `"http-0.0.4"` ones).
    pub fn http_for(
        version: hellas_fetch::HttpAdaptorVersion,
    ) -> Result<Self, CanonicalDecodeError> {
        Self::new(
            version.as_str(),
            "https-request-roots-and-spki-no-redirect-0.0.2",
        )
    }

    pub fn adaptor(&self) -> &str {
        self.application.adaptor()
    }
    pub fn driver(&self) -> &str {
        &self.driver
    }

    /// Exact DAG-CBOR `[domain, adaptor, schema, driver, egress-kind, endpoint]`;
    /// request-URL egress is kind 0 with an empty endpoint.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = DagCborEncoder::new();
        encoder.array(6);
        encoder.str(DOMAIN);
        encoder.str(self.adaptor());
        encoder.str(schema_for_adaptor(self.adaptor()).0);
        encoder.str(&self.driver);
        encoder.u64(0);
        encoder.str("");
        encoder.into_bytes()
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CanonicalDecodeError> {
        if bytes.len() > MAX_FETCH_CONTRACT_BYTES {
            return Err(invalid("Fetch contract exceeds byte limit"));
        }
        let mut decoder = CanonicalDecoder::new(bytes);
        decoder.array_exact(6)?;
        decoder.expect_str(DOMAIN)?;
        let adaptor = decoder.str()?;
        let schema = decoder.str()?;
        if schema != schema_for_adaptor(adaptor).0 {
            return Err(invalid("unknown Fetch contract schema"));
        }
        let driver = decoder.str()?;
        let kind = decoder.u64()?;
        let endpoint = decoder.str()?;
        if (kind, endpoint) != (0, "") {
            return Err(invalid("unknown Fetch egress contract"));
        }
        decoder.finish()?;
        let contract = Self::new(adaptor, driver)?;
        if contract.canonical_bytes() != bytes {
            return Err(invalid("noncanonical Fetch contract"));
        }
        Ok(contract)
    }

    pub fn content_id(&self) -> ContentId {
        ContentId::hash(&self.canonical_bytes())
    }
    pub fn manifest(&self) -> ProgramManifest {
        ProgramManifest::new(self.application.clone(), self.content_id(), None)
    }
    pub fn manifest_id(&self) -> ContentId {
        self.manifest().content_id()
    }
}

fn invalid(message: impl Into<String>) -> CanonicalDecodeError {
    CanonicalDecodeError::new(message)
}

impl Serialize for FetchContract {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let mut value = serializer.serialize_struct("FetchContract", 4)?;
        value.serialize_field("adaptor", self.adaptor())?;
        value.serialize_field("schema", schema_for_adaptor(self.adaptor()).1)?;
        value.serialize_field("driver", &self.driver)?;
        value.serialize_field("egress", "request_url")?;
        value.end()
    }
}

impl<'de> Deserialize<'de> for FetchContract {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            schema: String,
            egress: String,
            adaptor: String,
            driver: String,
        }
        let value = Fields::deserialize(deserializer)?;
        if value.schema != schema_for_adaptor(&value.adaptor).1 || value.egress != "request_url" {
            return Err(D::Error::custom("unknown Fetch contract"));
        }
        Self::new(value.adaptor, value.driver).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(adaptor: &str, driver: &str) -> FetchContract {
        FetchContract::new(adaptor, driver).unwrap()
    }

    #[test]
    fn generic_http_contract_has_fixed_bytes_and_manifest() {
        let contract = FetchContract::http_for(hellas_fetch::HttpAdaptorVersion::V0_0_3).unwrap();
        let hex: String = contract
            .canonical_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hex,
            "86781868656c6c61732e66657463682e636f6e74726163742e76316a687474702d302e302e33781b68656c6c61732e66657463682e736368656d612e687474702e7632782e68747470732d726571756573742d726f6f74732d616e642d73706b692d6e6f2d72656469726563742d302e302e320060"
        );
        assert_eq!(
            contract.manifest_id().to_string(),
            "4363a7e16070be0ec6bc893074d8b84bfc17cdc1f430c6fc7d5392df69f8cae8"
        );
        let v4 = FetchContract::http().unwrap();
        let m4 = "312d77b5e4372541589255ec1a1a2d25b137fc7bcfe5ca661921399b8324ba40";
        assert_eq!(v4.manifest_id().to_string(), m4);
        let (b4, cb4) = (
            v4.canonical_bytes(),
            crate::canonical_dag_cbor(&v4).unwrap(),
        );
        assert!(
            !b4.windows(HTTP_SCHEMA_V2.len())
                .any(|w| w == HTTP_SCHEMA_V2.as_bytes())
        );
        assert!(!cb4.windows(7).any(|w| w == b"http_v2"));
        let mut e = DagCborEncoder::new();
        e.array(6);
        for f in [
            DOMAIN,
            hellas_fetch::HTTP_ADAPTOR,
            HTTP_SCHEMA_V2,
            v4.driver(),
        ] {
            e.str(f);
        }
        e.u64(0);
        e.str("");
        assert!(FetchContract::from_canonical_bytes(&e.into_bytes()).is_err());
    }

    #[test]
    fn contract_commits_every_execution_term_without_a_vendor_registry() {
        let original = descriptor("example-adapter-1", "driver-1");
        for contract in [
            FetchContract::http().unwrap(),
            original.clone(),
            descriptor("another-adapter-1", "driver-1"),
            descriptor("example-adapter-1", "driver-2"),
        ] {
            let bytes = contract.canonical_bytes();
            assert_eq!(
                FetchContract::from_canonical_bytes(&bytes).unwrap(),
                contract
            );
            assert_eq!(contract.content_id(), ContentId::hash(&bytes));
            assert_eq!(contract.manifest().root(), contract.content_id());
            assert_eq!(
                contract.manifest().application().evaluator(),
                FETCH_EVALUATOR
            );
            #[cfg(feature = "fetch")]
            {
                let json = serde_json::to_vec(&contract).unwrap();
                assert_eq!(
                    serde_json::from_slice::<FetchContract>(&json).unwrap(),
                    contract
                );
            }
            if contract != original {
                assert_ne!(contract.manifest_id(), original.manifest_id());
            }
        }
    }

    #[test]
    fn unknown_schemas_and_noncanonical_contracts_are_rejected() {
        let original = FetchContract::http().unwrap();
        let mut unknown = DagCborEncoder::new();
        unknown.array(6);
        unknown.str(DOMAIN);
        unknown.str(original.adaptor());
        unknown.str("unrecognized-request-and-result-v1");
        unknown.str(original.driver());
        unknown.u64(0);
        unknown.str("");
        assert!(FetchContract::from_canonical_bytes(&unknown.into_bytes()).is_err());
        let bytes = original.canonical_bytes();
        for end in 0..bytes.len() {
            assert!(FetchContract::from_canonical_bytes(&bytes[..end]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(FetchContract::from_canonical_bytes(&trailing).is_err());
        let mut nonminimal = vec![0x98, 6];
        nonminimal.extend_from_slice(&bytes[1..]);
        assert!(FetchContract::from_canonical_bytes(&nonminimal).is_err());
        assert!(
            FetchContract::from_canonical_bytes(&vec![0; MAX_FETCH_CONTRACT_BYTES + 1]).is_err()
        );
        #[cfg(feature = "fetch")]
        {
            let mut json = serde_json::to_value(&original).unwrap();
            json["schema"] = "future_schema".into();
            assert!(serde_json::from_value::<FetchContract>(json).is_err());
        }
    }

    #[test]
    fn identities_must_be_nonempty_and_descriptors_load_no_code() {
        assert!(FetchContract::new("adapter", "").is_err());
        assert!(FetchContract::new("", "driver").is_err());
        #[cfg(feature = "fetch")]
        {
            let mut json = serde_json::to_value(FetchContract::http().unwrap()).unwrap();
            json["plugin"] = "untrusted code".into();
            assert!(serde_json::from_value::<FetchContract>(json).is_err());
        }
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::str::FromStr;
use std::sync::{LazyLock, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hellas_rpc::{ContentId, DagCborEncoder};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest as _, Sha256};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert, aws_lc_rs};
use x509_cert::Certificate;

use x509_cert::der::Decode;

use crate::{AnchorTime, AttestationError};

/// Canonical tag of an Apple App Attest credential.
const CREDENTIAL_TAG: &str = "hellas.apple.app-attest.credential.v1";

const APP_ATTEST_EKU: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x04, 0x18];
const APP_ATTEST_EKU_DER: &[u8] = &[
    0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x04, 0x18,
];
const NONCE_OID: &str = "1.2.840.113635.100.8.2";
const PLATFORM_OID: &str = "1.2.840.113635.100.8.7";
const ACL_OID: &str = "1.2.840.113635.100.8.6";
const ACL: &[u8] = &[
    0x30, 0x46, 0xa3, 0x44, 0x04, 0x42, 0x30, 0x40, 0x0c, 0x02, 0x31, 0x31, 0x30, 0x3a, 0x30, 0x09,
    0x0c, 0x02, 0x6f, 0x6b, 0xa1, 0x03, 0x01, 0x01, 0xff, 0x30, 0x09, 0x0c, 0x02, 0x6f, 0x61, 0xa1,
    0x03, 0x01, 0x01, 0xff, 0x30, 0x0b, 0x0c, 0x04, 0x6f, 0x64, 0x65, 0x6c, 0xa1, 0x03, 0x01, 0x01,
    0xff, 0x30, 0x15, 0x0c, 0x04, 0x6f, 0x73, 0x67, 0x6e, 0xa0, 0x06, 0x0c, 0x04, 0x72, 0x73, 0x65,
    0x63, 0x30, 0x05, 0xa6, 0x03, 0x02, 0x01, 0x01,
];
const PRODUCTION_AAGUID: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";
const AUTH_DATA_FLAGS: u8 = 0xc0;
const APP_ATTEST_ROOT_CA_BASE64: &str = "MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYwJAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwKQXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNaFw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlvbiBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9ybmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdhNbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9auYen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijVoyFraWVIyd/dganmrduC1bmTBGwD";

/// Apple's pinned App Attestation Root CA in DER form.
pub fn apple_app_attest_root_ca() -> &'static [u8] {
    static ROOT: OnceLock<Vec<u8>> = OnceLock::new();
    ROOT.get_or_init(|| {
        STANDARD
            .decode(APP_ATTEST_ROOT_CA_BASE64)
            .expect("embedded Apple App Attestation Root CA is valid base64")
    })
}

/// Compute the WebAuthn RP-ID hash for the pinned Apple application identity.
pub fn apple_app_id_hash(team_id_and_bundle_id: &str) -> [u8; 32] {
    Sha256::digest(team_id_and_bundle_id.as_bytes()).into()
}

/// Apple App Attest's `clientDataHash` for protocol-owned statement bytes.
pub fn apple_client_data_hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub struct AppleCredential {
    pub attestation: Vec<u8>,
    pub client_data_hash: [u8; 32],
}

impl AppleCredential {
    pub fn content_id(&self) -> ContentId {
        let mut e = DagCborEncoder::new();
        e.array(3);
        e.str(CREDENTIAL_TAG);
        e.bytes(&self.attestation);
        e.bytes(&self.client_data_hash);
        ContentId::hash(&e.into_bytes())
    }
}

/// The persistable output of one successful Apple credential registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredAppleCredential {
    pub rp_id_hash: [u8; 32],
    pub id: ContentId,
    pub public_key: [u8; 33],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppleCredentialIdentity {
    pub public_key: [u8; 33],
    pub rp_id_hash: [u8; 32],
    pub cd_hash: [u8; 32],
}

/// Persistent high-water-mark port for live Apple assertion counters.
pub trait AssertionCounterStore {
    fn advance(&self, public_key: &[u8; 33], counter: u32) -> Result<(), AttestationError>;
}

/// A provisioned app instance on a Full-Security/SIP Mac endorsed the statement.
/// This does not prove that the computation was performed or performed correctly.
#[derive(Debug, PartialEq, Eq)]
pub struct AppleClaims {
    pub cd_hash: [u8; 32],
    pub counter: u32,
}

/// The Gate app, accepted by default in any build.
pub const DEFAULT_APP_ID: &str = "2F53L9ZR3N.ai.hellas.gate";

/// An Apple team ID and bundle ID joined by a dot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AppleAppId(String);

impl FromStr for AppleAppId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.to_owned().try_into()
    }
}

impl TryFrom<String> for AppleAppId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.split_once('.').is_some_and(|(team, bundle)| {
            team.len() == 10
                && team
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
                && !bundle.is_empty()
        }) {
            Ok(Self(value))
        } else {
            Err(
                "Apple app ID must contain a 10-character uppercase alphanumeric team ID, a dot, and a non-empty bundle ID",
            )
        }
    }
}

impl From<AppleAppId> for String {
    fn from(id: AppleAppId) -> Self {
        id.0
    }
}

/// The 32-byte code directory hash of an Apple app build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AppleCdHash([u8; 32]);

impl FromStr for AppleCdHash {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(value, &mut bytes)
            .map_err(|_| "Apple CDHash must be 64 hexadecimal digits")?;
        Ok(Self(bytes))
    }
}

impl TryFrom<String> for AppleCdHash {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<AppleCdHash> for String {
    fn from(hash: AppleCdHash) -> Self {
        hex::encode(hash.0)
    }
}

impl From<[u8; 32]> for AppleCdHash {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Accepted app IDs and builds. Without an explicit app list only Gate is accepted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplePolicy {
    require_apple_app_id: Option<BTreeSet<AppleAppId>>,
    require_apple_cdhash: Option<BTreeSet<AppleCdHash>>,
}

impl ApplePolicy {
    pub fn new(
        require_apple_app_id: BTreeSet<AppleAppId>,
        require_apple_cdhash: Option<BTreeSet<AppleCdHash>>,
    ) -> Result<Self, AttestationError> {
        if require_apple_app_id.is_empty() {
            return Err(AttestationError::Malformed("Apple app ID policy"));
        }
        if matches!(&require_apple_cdhash, Some(hashes) if hashes.is_empty()) {
            return Err(AttestationError::Malformed("Apple CDHash policy"));
        }
        Ok(Self {
            require_apple_app_id: Some(require_apple_app_id),
            require_apple_cdhash,
        })
    }

    pub fn from_requirements(
        app_ids: Option<&[AppleAppId]>,
        cd_hashes: Option<&[AppleCdHash]>,
    ) -> Result<Self, AttestationError> {
        Self::default().narrowed(app_ids, cd_hashes)
    }

    pub fn has_explicit_pins(&self) -> bool {
        self.require_apple_app_id.is_some() || self.require_apple_cdhash.is_some()
    }

    /// Return only explicit pins for saving with a job.
    pub fn into_pins(self) -> (Option<Vec<AppleAppId>>, Option<Vec<AppleCdHash>>) {
        (
            self.require_apple_app_id
                .map(|ids| ids.into_iter().collect()),
            self.require_apple_cdhash
                .map(|hashes| hashes.into_iter().collect()),
        )
    }

    /// Intersect job and target requirements. Only an implicit Gate default
    /// yields to another app ID.
    pub fn narrowed(
        &self,
        app_ids: Option<&[AppleAppId]>,
        cd_hashes: Option<&[AppleCdHash]>,
    ) -> Result<Self, AttestationError> {
        fn intersect<T: Clone + Ord>(
            current: Option<&BTreeSet<T>>,
            added: Option<&[T]>,
            name: &'static str,
        ) -> Result<Option<BTreeSet<T>>, AttestationError> {
            let Some(added) = added else {
                return Ok(current.cloned());
            };
            if added.is_empty() {
                return Err(AttestationError::Malformed(name));
            }
            let pins: BTreeSet<_> = added
                .iter()
                .filter(|pin| current.is_none_or(|set| set.contains(*pin)))
                .cloned()
                .collect();
            if pins.is_empty() {
                return Err(AttestationError::Malformed(
                    "Apple policy: the job and target pins conflict",
                ));
            }
            Ok(Some(pins))
        }
        Ok(Self {
            require_apple_app_id: intersect(
                self.require_apple_app_id.as_ref(),
                app_ids,
                "Apple app ID policy",
            )?,
            require_apple_cdhash: intersect(
                self.require_apple_cdhash.as_ref(),
                cd_hashes,
                "Apple CDHash policy",
            )?,
        })
    }

    /// Register a credential whose RP ID is one of the accepted app IDs.
    pub fn register(
        &self,
        credential: &AppleCredential,
        root: &[u8],
        anchor: AnchorTime,
    ) -> Result<RegisteredAppleCredential, AttestationError> {
        static GATE: LazyLock<BTreeSet<AppleAppId>> =
            LazyLock::new(|| [AppleAppId(DEFAULT_APP_ID.into())].into());
        let registered = register_apple(credential, root, anchor)?;
        let app_ids = self.require_apple_app_id.as_ref().unwrap_or(&GATE);
        if !app_ids
            .iter()
            .any(|id| apple_app_id_hash(&id.0) == registered.rp_id_hash)
        {
            return Err(AttestationError::AppleAppIdMismatch {
                rp_id_hash: registered.rp_id_hash,
                required: app_ids.iter().map(|id| id.0.clone()).collect(),
            });
        }
        Ok(registered)
    }

    /// Verify an assertion from a credential this policy registered.
    pub fn verify_assertion(
        &self,
        assertion: &[u8],
        client_data_hash: &[u8; 32],
        credential: &RegisteredAppleCredential,
    ) -> Result<AppleClaims, AttestationError> {
        self.check_build(verify_apple_assertion(
            assertion,
            client_data_hash,
            credential,
        )?)
    }

    pub fn check_build(&self, claims: AppleClaims) -> Result<AppleClaims, AttestationError> {
        if self
            .require_apple_cdhash
            .as_ref()
            .is_some_and(|hashes| !hashes.contains(&AppleCdHash(claims.cd_hash)))
        {
            return Err(AttestationError::AppleCdHashMismatch(claims.cd_hash));
        }
        Ok(claims)
    }
}

pub fn register_apple(
    credential: &AppleCredential,
    root: &[u8],
    anchor: AnchorTime,
) -> Result<RegisteredAppleCredential, AttestationError> {
    let object: AttestationObject = cbor(&credential.attestation, "Apple attestation")?;
    if object.fmt != "apple-appattest" || object.statement.certificates.len() != 2 {
        return Err(AttestationError::Credential);
    }
    let leaf = verify_chain(&object.statement.certificates, root, anchor)?;
    let auth = attestation_auth_data(&object.auth_data)?;
    let extensions = leaf
        .tbs_certificate()
        .extensions()
        .ok_or(AttestationError::Credential)?;
    let extension = |oid: &str| {
        extensions
            .iter()
            .find(|extension| extension.extn_id.to_string() == oid)
            .map(|extension| extension.extn_value.as_bytes())
            .ok_or(AttestationError::Credential)
    };
    if extension(ACL_OID)? != ACL || !extension(PLATFORM_OID)?.ends_with(b"\x04\x06macosx") {
        return Err(AttestationError::Credential);
    }
    let nonce =
        Sha256::digest([object.auth_data.as_slice(), &credential.client_data_hash].concat());
    let nonce_extension = extension(NONCE_OID)?;
    if nonce_extension.len() != 38
        || nonce_extension[..6] != [0x30, 0x24, 0xa1, 0x22, 0x04, 0x20]
        || nonce_extension[6..] != nonce[..]
    {
        return Err(AttestationError::Credential);
    }
    let compressed = public_key(&leaf, auth.credential_id)?;
    Ok(RegisteredAppleCredential {
        rp_id_hash: auth.rp_id_hash,
        id: credential.content_id(),
        public_key: compressed,
    })
}

pub fn apple_credential_identity(
    attestation: &[u8],
) -> Result<AppleCredentialIdentity, AttestationError> {
    let object: AttestationObject = cbor(attestation, "Apple attestation")?;
    let auth = attestation_auth_data(&object.auth_data)?;
    let leaf = object
        .statement
        .certificates
        .first()
        .ok_or(AttestationError::Credential)?;
    let leaf = Certificate::from_der(leaf).map_err(|_| AttestationError::Credential)?;
    let cd_hash = attestation_cd_hash(auth.credential_data)?;
    Ok(AppleCredentialIdentity {
        public_key: public_key(&leaf, auth.credential_id)?,
        rp_id_hash: auth.rp_id_hash,
        cd_hash,
    })
}

fn attestation_cd_hash(credential_data: &[u8]) -> Result<[u8; 32], AttestationError> {
    let mut cursor = Cursor::new(credential_data);
    let _: ciborium::Value = ciborium::from_reader(&mut cursor)
        .map_err(|_| AttestationError::Malformed("Apple credential public key"))?;
    let extensions = credential_data
        .get(cursor.position() as usize..)
        .ok_or(AttestationError::Credential)?;
    apple_cd_hash(extensions, "Apple attestation extensions")
}

fn public_key(
    certificate: &Certificate,
    credential_id: &[u8],
) -> Result<[u8; 33], AttestationError> {
    let public_key = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or(AttestationError::Credential)?;
    if Sha256::digest(public_key).as_slice() != credential_id {
        return Err(AttestationError::Credential);
    }
    let key =
        VerifyingKey::from_sec1_bytes(public_key).map_err(|_| AttestationError::Credential)?;
    key.to_sec1_point(true)
        .as_bytes()
        .try_into()
        .map_err(|_| AttestationError::Credential)
}

fn verify_apple_assertion(
    assertion: &[u8],
    client_data_hash: &[u8; 32],
    credential: &RegisteredAppleCredential,
) -> Result<AppleClaims, AttestationError> {
    let assertion: Assertion = cbor(assertion, "Apple assertion")?;
    let rp_id_hash = assertion
        .authenticator_data
        .get(..32)
        .ok_or(AttestationError::Binding)?;
    if rp_id_hash != credential.rp_id_hash {
        return Err(AttestationError::Binding);
    }
    let signature =
        Signature::from_der(&assertion.signature).map_err(|_| AttestationError::Signature)?;
    let key = VerifyingKey::from_sec1_bytes(&credential.public_key)
        .map_err(|_| AttestationError::Credential)?;
    let digest =
        Sha256::digest([assertion.authenticator_data.as_slice(), client_data_hash].concat());
    key.verify(&digest, &signature)
        .map_err(|_| AttestationError::Signature)?;
    assertion_auth_data(&assertion.authenticator_data)
}

fn verify_chain(
    certificates: &[ByteBuf],
    root: &[u8],
    anchor: AnchorTime,
) -> Result<Certificate, AttestationError> {
    let leaf = CertificateDer::from(certificates[0].as_ref());
    let intermediate = CertificateDer::from(certificates[1].as_ref());
    let root = CertificateDer::from(root);
    let end = EndEntityCert::try_from(&leaf).map_err(|_| AttestationError::Credential)?;
    let anchors = [anchor_from_trusted_cert(&root).map_err(|_| AttestationError::Credential)?];
    let intermediates = [intermediate];
    #[allow(deprecated)]
    let algorithms = [
        aws_lc_rs::ECDSA_P256_SHA256,
        aws_lc_rs::ECDSA_P384_SHA256,
        aws_lc_rs::ECDSA_P384_SHA384,
    ];
    end.verify_for_usage(
        &algorithms,
        &anchors,
        &intermediates,
        UnixTime::since_unix_epoch(Duration::from_secs(anchor.0)),
        KeyUsage::required_if_present(APP_ATTEST_EKU),
        None,
        None,
    )
    .map_err(|_| AttestationError::Credential)?;
    let leaf = Certificate::from_der(&certificates[0]).map_err(|_| AttestationError::Credential)?;
    let eku = leaf
        .tbs_certificate()
        .extensions()
        .and_then(|extensions| {
            extensions
                .iter()
                .find(|extension| extension.extn_id.to_string() == "2.5.29.37")
        })
        .ok_or(AttestationError::Credential)?;
    if eku.extn_value.as_bytes() != APP_ATTEST_EKU_DER {
        return Err(AttestationError::Credential);
    }
    Ok(leaf)
}

struct AttestationAuth<'a> {
    rp_id_hash: [u8; 32],
    credential_id: &'a [u8],
    credential_data: &'a [u8],
}

fn attestation_auth_data(data: &[u8]) -> Result<AttestationAuth<'_>, AttestationError> {
    if data.len() < 55 || data[32] != AUTH_DATA_FLAGS || data[33..37] != [0; 4] {
        return Err(AttestationError::Credential);
    }
    if data[37..53] != *PRODUCTION_AAGUID {
        return Err(AttestationError::Credential);
    }
    let credential_len = u16::from_be_bytes([data[53], data[54]]) as usize;
    let credential_end = 55_usize
        .checked_add(credential_len)
        .ok_or(AttestationError::Credential)?;
    let credential_id = data
        .get(55..credential_end)
        .ok_or(AttestationError::Credential)?;
    if credential_id.len() != 32 {
        return Err(AttestationError::Credential);
    }
    Ok(AttestationAuth {
        rp_id_hash: data[..32].try_into().unwrap(),
        credential_id,
        credential_data: &data[credential_end..],
    })
}

fn assertion_auth_data(data: &[u8]) -> Result<AppleClaims, AttestationError> {
    if data.len() < 37 || data[32] != AUTH_DATA_FLAGS {
        return Err(AttestationError::Binding);
    }
    let cd_hash = apple_cd_hash(&data[37..], "Apple authenticator extensions")?;
    Ok(AppleClaims {
        cd_hash,
        counter: u32::from_be_bytes(data[33..37].try_into().unwrap()),
    })
}

fn apple_cd_hash(bytes: &[u8], name: &'static str) -> Result<[u8; 32], AttestationError> {
    if bytes.is_empty() {
        return Err(AttestationError::AppleCdHashMissing);
    }
    let extensions: BTreeMap<String, ByteBuf> = cbor(bytes, name)?;
    let cd_hash: [u8; 32] = extensions
        .get("apple_cd_hash_hash_01")
        .and_then(|value| value.as_ref().try_into().ok())
        .ok_or(AttestationError::AppleCdHashMissing)?;
    if extensions.get("apple_cd_hash_type_01").map(ByteBuf::as_ref) != Some(&[2])
        || extensions
            .get("apple_validation_category_01")
            .map(ByteBuf::as_ref)
            != Some(&[6, 0, 0, 0])
    {
        return Err(AttestationError::Credential);
    }
    Ok(cd_hash)
}

fn cbor<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    name: &'static str,
) -> Result<T, AttestationError> {
    let mut cursor = Cursor::new(bytes);
    let value =
        ciborium::from_reader(&mut cursor).map_err(|_| AttestationError::Malformed(name))?;
    if cursor.position() as usize != bytes.len() {
        return Err(AttestationError::Malformed(name));
    }
    Ok(value)
}

#[derive(Deserialize)]
struct AttestationObject {
    fmt: String,
    #[serde(rename = "attStmt")]
    statement: AttestationStatement,
    #[serde(rename = "authData")]
    auth_data: ByteBuf,
}

#[derive(Deserialize)]
struct AttestationStatement {
    #[serde(rename = "x5c")]
    certificates: Vec<ByteBuf>,
}

#[derive(Deserialize)]
struct Assertion {
    #[serde(rename = "authenticatorData")]
    authenticator_data: ByteBuf,
    signature: ByteBuf,
}

/// Verify the reusable provider genesis assertion under an already registered
/// Apple credential. Enrollment assertions never advance the live Open counter.
pub fn verify_apple_provider_genesis(
    genesis: &hellas_rpc::SignedProviderGenesis,
    credential: &RegisteredAppleCredential,
) -> Result<AppleClaims, AttestationError> {
    use hellas_auth::PublicKey;
    use hellas_rpc::{PlatformCredential, RootKind, RootProof};
    let statement = &genesis.statement;
    if statement.root_kind != RootKind::SecureEnclave
        || statement.platform_credential != PlatformCredential::Registered(credential.id)
        || statement.root_public_key != PublicKey::P256(credential.public_key)
    {
        return Err(AttestationError::Credential);
    }
    let RootProof::AppleAppAttest(assertion) = &genesis.root_proof else {
        return Err(AttestationError::RootProofKind);
    };
    verify_apple_assertion(
        assertion,
        &apple_client_data_hash(&statement.canonical_bytes()),
        credential,
    )
}

#[cfg(test)]
mod chain_tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    };

    #[test]
    fn generated_chain_requires_selected_root_time_and_attestation_eku() {
        fn ca_params(name: &str) -> CertificateParams {
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            params
        }
        let valid_time = AnchorTime(1_790_996_283);
        let root =
            CertifiedIssuer::self_signed(ca_params("test root"), KeyPair::generate().unwrap())
                .unwrap();
        let intermediate = CertifiedIssuer::signed_by(
            ca_params("test intermediate"),
            KeyPair::generate().unwrap(),
            &root,
        )
        .unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[2, 5, 29, 37],
                APP_ATTEST_EKU_DER.to_vec(),
            ));
        let leaf = params.signed_by(&key, &intermediate).unwrap();
        let chain = vec![
            ByteBuf::from(leaf.der().to_vec()),
            ByteBuf::from(intermediate.der().to_vec()),
        ];
        assert!(verify_chain(&chain, root.der(), valid_time).is_ok());
        assert!(verify_chain(&chain, apple_app_attest_root_ca(), valid_time).is_err());
        assert!(verify_chain(&chain, root.der(), AnchorTime(0)).is_err());
        let mut wrong_usage = CertificateParams::default();
        wrong_usage
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let leaf = wrong_usage.signed_by(&key, &intermediate).unwrap();
        let chain = vec![ByteBuf::from(leaf.der().to_vec()), chain[1].clone()];
        assert!(verify_chain(&chain, root.der(), valid_time).is_err());
    }
}

//! Canonical private authorization, result, and payment records.
//!
//! Both parties sign the authorization; the provider signs the result;
//! the client signs the payment binding and kernel [`LaneCert`].
//! Digests bind the network and channel. Consensus settles the cumulative
//! certificate, while these private records identify the job it paid for.
//!
//! [`CreditLedger`] checks cumulative payment arithmetic. Durable endpoint
//! state in `hellas-channel` prevents duplicate job payments across restarts.
//! Payment requires an authenticated result that obeys the declared stop rule.
//! The shared authorization and result also support signed violation evidence.
//!
//! Fixed-width preimages use [`SingleChunkHasher`] with compile-time bounds
//! below [`hellas_xet::MIN_CHUNK_SIZE`]. Variable-width preimages use
//! [`XetFileHasher`]. Signatures accompany the bodies rather than changing
//! their canonical encoding; changing a domain or encoding changes signatures.

use hellas_kernel::{
    BufferWriter, ChannelTerms, Decode, DecodeError, EdgeId, Encode, Key, LaneCert, NetworkId,
    PayloadHash, Side, TermsHash, WorkContentRef, WorkJobDeadlines,
};
pub use hellas_kernel::{WorkAnchor, WorkAuthorization, WorkResult, WorkResultOutcome};
use hellas_xet::{MIN_CHUNK_SIZE, SingleChunkHasher, XetFileHasher};

use hellas_auth::Digest;
use hellas_rpc::protocol::value::{CanonicalDecodeError, canonical_dag_cbor, decode_dag_cbor};
use hellas_rpc::{ContentId, OutputEventEnvelope};

/// Converts an invocation content reference to its fixed-width signed form.
pub const fn work_content(reference: hellas_rpc::ContentRef) -> WorkContentRef {
    WorkContentRef {
        id: reference.id().digest(),
        bytes: reference.bytes(),
    }
}

/// Converts fixed-width signed content back to the invocation API's type.
pub const fn rpc_content(reference: WorkContentRef) -> hellas_rpc::ContentRef {
    hellas_rpc::ContentRef::new(
        ContentId::from_bytes(reference.id.into_bytes()),
        reference.bytes,
    )
}

/// Allocating encoding for native/wire consumers; the kernel remains allocation-free.
pub fn encode_kernel<E: Encode>(value: &E) -> Vec<u8> {
    let mut bytes = vec![0; value.encoded_size()];
    let written = value.write_to(&mut bytes);
    bytes.truncate(written);
    bytes
}

// ── Domains ───────────────────────────────────────────────────────────
//
// Every digest in this module is the Xet hash of one of these byte
// strings followed by canonical fields. Changing a string changes every
// digest computed under it, which is why they are written once here and
// never spelled at a call site.

/// Salted commitment to the static channel credit policy.
const PAID_CHANNEL_POLICY: &[u8] = b"hellas.work.paid-channel-policy.v2";

/// The job authorization, whose digest is the `work_id`.
/// The provider's signed result.
/// The client's binding of one certificate to one job's result.
const PAYMENT_BINDING: &[u8] = b"hellas.work.payment-binding.v1";
/// The client's request that one job's plaintext be released to it, on
/// one connection.
const DELIVERY_REQUEST: &[u8] = b"hellas.work.delivery-request.v1";

// ── Envelope ──────────────────────────────────────────────────────────

/// First envelope byte of every fixed private record.
const FORMAT_VERSION: u8 = 1;

/// Private-record tags shared by the endpoints; these are never L1 bytes.
pub(crate) mod tag {
    // Tags 1, 2 and 5 are reserved.
    pub(crate) const PAID_CHANNEL_POLICY: u8 = 0;
    pub(crate) const PAYMENT_BINDING: u8 = 4;
    pub(crate) const GRANT_JOB_AUTHORIZATION_V1: u8 = 10;
}

/// Bytes the envelope occupies: `format_version:u8 || record_tag:u8`.
const ENVELOPE_SIZE: usize = 2;

// ── Errors ────────────────────────────────────────────────────────────

/// Why a paid-work record was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PaidWorkError {
    /// A shared kernel record did not decode canonically.
    #[error("paid-work record: {0:?}")]
    CanonicalRecord(DecodeError),
    /// The envelope's first byte was not the format version `1`.
    #[error("private-work format version {actual} is not {FORMAT_VERSION}")]
    UnknownFormatVersion {
        /// Version byte carried.
        actual: u8,
    },
    /// The envelope named a different record than the one being decoded.
    #[error("private-work record tag {actual} is not the expected {expected}")]
    WrongRecordTag {
        /// Tag the decoder wanted.
        expected: u8,
        /// Tag the bytes carried.
        actual: u8,
    },
    /// A fixed record was truncated, padded, or trailed.
    #[error("private-work record is {actual} bytes, expected exactly {expected}")]
    RecordLength {
        /// Length this record always has.
        expected: usize,
        /// Length the bytes had.
        actual: usize,
    },
    /// A field did not equal the value the surrounding context fixes.
    #[error("{field} does not match the value its channel, policy, or authorization fixes")]
    Mismatch {
        /// Which field disagreed.
        field: &'static str,
    },
    /// The price was zero or above the quoted price limit.
    #[error("price {price} is outside 1..={max_job_price}")]
    PriceOutOfRange {
        /// Price the authorization named.
        price: u64,
        /// Largest price the worker committed to cover.
        max_job_price: u64,
    },
    /// The signing height was already past the acceptance deadline.
    #[error("finalized height {height} is past the acceptance deadline {deadline}")]
    AcceptanceExpired {
        /// Finalized height at the signature.
        height: u64,
        /// Deadline the authorization carries.
        deadline: u64,
    },
    /// A profile bound that must be positive was zero.
    #[error("execution policy field {field} must not be zero")]
    PolicyZero {
        /// Which bound was zero.
        field: &'static str,
    },
    /// A request exceeded the resource envelope both parties authorize.
    #[error("{field} is {actual}, over the authorized limit {limit}")]
    OverEnvelope {
        /// Which bound was exceeded.
        field: &'static str,
        /// Value the request asked for.
        actual: u64,
        /// Value the signed policy allows.
        limit: u64,
    },
    /// A nested canonical body was not canonical.
    #[error("prepared input body: {0}")]
    Body(#[from] CanonicalDecodeError),
    /// Checked arithmetic would have wrapped.
    #[error("checked arithmetic overflowed computing {field}")]
    Overflow {
        /// Which computation overflowed.
        field: &'static str,
    },
    /// The payment would settle more than the edge can pay.
    #[error("cumulative {cumulative} exceeds the payment edge capacity {capacity}")]
    OverCapacity {
        /// Cumulative the payment would reach.
        cumulative: u64,
        /// Capacity the kernel will admit on this edge.
        capacity: u64,
    },
    /// The events offered as one job's terminal transcript are not one,
    /// or the bytes offered are not events at all.
    ///
    /// The text is the stream verifier's or the codec's own, rendered
    /// rather than nested: neither error type is `Clone` or `PartialEq`,
    /// and this one is both because every record rule here is compared
    /// in a test. Nothing decides on the string.
    #[error("terminal transcript: {0}")]
    Transcript(String),
}

// ── Records ───────────────────────────────────────────────────────────

/// A fixed-width record used by the channel journal and wire messages.
pub trait PrivateRecord: Sized {
    const ENCODED_SIZE: usize;

    fn encode(&self) -> Vec<u8>;

    fn decode(bytes: &[u8]) -> Result<Self, PaidWorkError>;
}

pub(crate) fn record_buffer(tag: u8, size: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(size);
    bytes.extend_from_slice(&[FORMAT_VERSION, tag]);
    bytes
}

pub(crate) fn record_body(
    bytes: &[u8],
    tag: u8,
    size: usize,
) -> Result<BodyReader<'_>, PaidWorkError> {
    if bytes.len() != size {
        return Err(PaidWorkError::RecordLength {
            expected: size,
            actual: bytes.len(),
        });
    }
    let version = bytes[0];
    if version != FORMAT_VERSION {
        return Err(PaidWorkError::UnknownFormatVersion { actual: version });
    }
    let actual = bytes[1];
    if actual != tag {
        return Err(PaidWorkError::WrongRecordTag {
            expected: tag,
            actual,
        });
    }
    Ok(BodyReader {
        bytes: &bytes[ENVELOPE_SIZE..],
    })
}

/// Exposure limits for jobs authorized by one payer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreditLimits {
    pub compute_credit_limit: u64,
    pub delivery_credit_limit: u64,
}

/// The private credit limits for each payer, signed at channel setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaidChannelPolicy {
    pub a: CreditLimits,
    pub b: CreditLimits,
}

impl PaidChannelPolicy {
    pub const fn one_way(compute_credit_limit: u64, delivery_credit_limit: u64) -> Self {
        Self {
            a: CreditLimits {
                compute_credit_limit,
                delivery_credit_limit,
            },
            b: CreditLimits {
                compute_credit_limit: 0,
                delivery_credit_limit: 0,
            },
        }
    }

    pub const fn for_payer(self, payer: hellas_kernel::Side) -> CreditLimits {
        match payer {
            hellas_kernel::Side::A => self.a,
            hellas_kernel::Side::B => self.b,
        }
    }

    /// Whether every funded lane can carry one job at `price`.
    pub fn admits_price(self, price: u64, sides: &[hellas_kernel::SideTerms; 2]) -> bool {
        hellas_kernel::Side::ALL.into_iter().all(|payer| {
            let lane = sides[payer.index()];
            let limits = self.for_payer(payer);
            lane.cap == 0
                || (price <= lane.cap
                    && price <= sides[payer.other().index()].job_price_max
                    && price <= limits.compute_credit_limit
                    && price <= limits.delivery_credit_limit)
        })
    }
}

impl PrivateRecord for PaidChannelPolicy {
    const ENCODED_SIZE: usize = ENVELOPE_SIZE + 4 * 8;

    fn encode(&self) -> Vec<u8> {
        let mut out = record_buffer(tag::PAID_CHANNEL_POLICY, Self::ENCODED_SIZE);
        for limits in [self.a, self.b] {
            put_u64(&mut out, limits.compute_credit_limit);
            put_u64(&mut out, limits.delivery_credit_limit);
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, PaidWorkError> {
        let mut reader = record_body(bytes, tag::PAID_CHANNEL_POLICY, Self::ENCODED_SIZE)?;
        let mut limits = || -> Result<CreditLimits, PaidWorkError> {
            Ok(CreditLimits {
                compute_credit_limit: reader.u64()?,
                delivery_credit_limit: reader.u64()?,
            })
        };
        Ok(Self {
            a: limits()?,
            b: limits()?,
        })
    }
}

impl PrivateRecord for WorkAuthorization {
    const ENCODED_SIZE: usize = Self::MAX_ENCODED_SIZE;

    fn encode(&self) -> Vec<u8> {
        encode_kernel(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, PaidWorkError> {
        Self::decode_exact(bytes).map_err(PaidWorkError::CanonicalRecord)
    }
}

impl PrivateRecord for WorkResult {
    const ENCODED_SIZE: usize = Self::MAX_ENCODED_SIZE;

    fn encode(&self) -> Vec<u8> {
        encode_kernel(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self, PaidWorkError> {
        Self::decode_exact(bytes).map_err(PaidWorkError::CanonicalRecord)
    }
}

/// The client's statement of what one certificate paid for.
///
/// This is the record that gives the scalar a meaning: it names the job,
/// the exact result being paid for, and the exact certificate paying for
/// it. The client signs it, and only the client: the price is fixed by
/// the authorization both parties signed, and the result is already the
/// provider's own signed statement, so a provider counter-signature here
/// would restate two things it has already said.
///
/// It carries no price and no cumulative. Both are derivable — the price
/// from the authorization the `work_id` is the digest of, the cumulative
/// from the certificate — and a copy of a derivable number is a second
/// place for it to disagree.
///
/// It carries no channel id either. The digest this record is signed as
/// binds the network and the channel ([`payment_binding_digest`]), so a
/// binding lifted into another channel is not a binding there.
///
/// It is private evidence: consensus never sees it, and it never alters
/// settlement. It exists so a crash-recovered endpoint can prove to
/// itself what a number bought.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentBindingV1 {
    /// The accepted job being paid for.
    pub work_id: Digest,
    /// The provider-signed result being paid for.
    pub result_digest: Digest,
    /// Digest of the exact certificate the client signed.
    pub certificate_digest: PayloadHash,
}

impl PrivateRecord for PaymentBindingV1 {
    const ENCODED_SIZE: usize = ENVELOPE_SIZE + 3 * 32;

    fn encode(&self) -> Vec<u8> {
        let mut out = record_buffer(tag::PAYMENT_BINDING, Self::ENCODED_SIZE);
        out.extend_from_slice(self.work_id.as_bytes());
        out.extend_from_slice(self.result_digest.as_bytes());
        out.extend_from_slice(self.certificate_digest.as_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, PaidWorkError> {
        let mut reader = record_body(bytes, tag::PAYMENT_BINDING, Self::ENCODED_SIZE)?;
        Ok(Self {
            work_id: Digest::from_bytes(reader.bytes32()?),
            result_digest: Digest::from_bytes(reader.bytes32()?),
            certificate_digest: PayloadHash::from_bytes(reader.bytes32()?),
        })
    }
}

// ── Body reading and writing ──────────────────────────────────────────

pub(crate) fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Cursor over a fixed record body.
///
/// Every integer here is unsigned big-endian and every digest is raw
/// 32 bytes; there is no length prefix inside a fixed body, because
/// every field's width is part of the schema.
#[derive(Debug)]
pub struct BodyReader<'a> {
    bytes: &'a [u8],
}

impl BodyReader<'_> {
    pub(crate) fn take<const N: usize>(&mut self) -> Result<[u8; N], PaidWorkError> {
        let (head, rest) = self
            .bytes
            .split_at_checked(N)
            .ok_or(PaidWorkError::RecordLength {
                expected: N,
                actual: self.bytes.len(),
            })?;
        let mut out = [0_u8; N];
        out.copy_from_slice(head);
        self.bytes = rest;
        Ok(out)
    }

    pub(crate) fn bytes32(&mut self) -> Result<[u8; 32], PaidWorkError> {
        self.take::<32>()
    }

    pub(crate) fn u64(&mut self) -> Result<u64, PaidWorkError> {
        self.take::<8>().map(u64::from_be_bytes)
    }
}

// ── Hashing ───────────────────────────────────────────────────────────

/// A [`NetworkId`] in its canonical encoding: one length byte, then the
/// id.
///
/// The kernel's own encoder writes it, so the network bytes inside these
/// digests are the same bytes inside a kernel authorization hash. The
/// length prefix is why a two-character id followed by a channel cannot
/// hash like a one-character id followed by a different one.
pub(crate) struct EncodedNetwork {
    bytes: [u8; <NetworkId as Encode>::MAX_ENCODED_SIZE],
    len: usize,
}

impl EncodedNetwork {
    pub(crate) fn new(network: NetworkId) -> Self {
        let mut bytes = [0_u8; <NetworkId as Encode>::MAX_ENCODED_SIZE];
        let mut writer = BufferWriter::new(&mut bytes);
        network.encode_to(&mut writer);
        let len = writer.position();
        Self { bytes, len }
    }

    /// Returns the encoded id, and nothing else.
    ///
    /// The index cannot be out of range: `BufferWriter` never reports a
    /// position past the buffer it was given. It is written as an index
    /// rather than a `get(..len).unwrap_or(&self.bytes)` because the
    /// fallback in that spelling is a *different preimage* — the whole
    /// zero-padded buffer — and every digest in this module would move
    /// silently under it. A bug that cannot happen should not have a
    /// second answer ready.
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// `XH(D, fields...)`: the single-chunk Xet hash of `D` followed by the
/// concatenated field bytes.
///
/// Every caller's complete preimage is bounded at compile time by an
/// assertion below, because [`SingleChunkHasher::update`] panics rather
/// than erroring once a preimage reaches [`MIN_CHUNK_SIZE`].
pub(crate) fn xh(domain: &[u8], fields: &[&[u8]]) -> Digest {
    let mut hasher = SingleChunkHasher::new();
    hasher.update(domain);
    for field in fields {
        hasher.update(field);
    }
    hasher.finalize()
}

/// `XFH(D, fields...)`: the streaming Xet file hash of the same bytes.
///
/// Used where a legal preimage can cross [`MIN_CHUNK_SIZE`]. It equals
/// one-shot [`Digest::hash`] of the same concatenation under every write
/// segmentation, which is what lets a caller stream a large body without
/// holding it.
pub fn xfh(domain: &[u8], fields: &[&[u8]]) -> Digest {
    let mut hasher = XetFileHasher::new();
    hasher.update(domain);
    for field in fields {
        hasher.update(field);
    }
    hasher.finalize()
}

const fn wider(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// Maximum over every fixed-width funding record.
const WIDEST_RECORD: usize = {
    let widths = [
        PaidChannelPolicy::ENCODED_SIZE,
        WorkAuthorization::ENCODED_SIZE,
        WorkResult::ENCODED_SIZE,
        crate::model::grant::GrantJobAuthorizationV1::ENCODED_SIZE,
        PaymentBindingV1::ENCODED_SIZE,
    ];
    let mut max = 0;
    let mut i = 0;
    while i < widths.len() {
        max = wider(max, widths[i]);
        i += 1;
    }
    max
};
const LONGEST_DOMAIN: usize = {
    let domains = [
        PAID_CHANNEL_POLICY,
        crate::model::grant::GRANT_JOB_AUTHORIZE,
        PAYMENT_BINDING,
    ];
    let mut max = 0;
    let mut i = 0;
    while i < domains.len() {
        max = wider(max, domains[i].len());
        i += 1;
    }
    max
};
const ENCODED_NETWORK: usize = <NetworkId as Encode>::MAX_ENCODED_SIZE;

/// Largest complete `XH` preimage this module can produce.
///
/// Every `XH` preimage has one of two shapes, and both are bounded below
/// rather than assumed to be covered by the other. The record-shaped
/// preimages — `domain || network || channel_id || record` — take the
/// widest record and the longest domain from the sets above, so a sixth
/// record, or one that grew, cannot invalidate this bound by being
/// overlooked.
const WIDEST_XH_PREIMAGE: usize = LONGEST_DOMAIN + ENCODED_NETWORK + 32 + WIDEST_RECORD;

const _: () = assert!(
    WIDEST_XH_PREIMAGE < MIN_CHUNK_SIZE,
    "a single-chunk preimage that reaches MIN_CHUNK_SIZE panics the hasher"
);

// ── The channel ───────────────────────────────────────────────────────

/// A funded channel and the private policy committed by its terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidChannel {
    network: NetworkId,
    payment_edge: EdgeId,
    payment_terms: ChannelTerms,
    payment_terms_hash: TermsHash,
    channel_policy: PaidChannelPolicy,
    id: Digest,
}

impl PaidChannel {
    /// Checks the private policy against the commitment in the funded terms.
    pub fn new(
        network: NetworkId,
        payment_edge: EdgeId,
        payment_terms: ChannelTerms,
        salt: &[u8; 32],
        channel_policy: PaidChannelPolicy,
    ) -> Result<Self, PaidWorkError> {
        if private_policy_commitment(network, salt, &channel_policy)
            != payment_terms.private_policy_commitment
        {
            return Err(PaidWorkError::Mismatch {
                field: "private_policy_commitment",
            });
        }
        let payment_terms_hash = payment_terms.hash();
        let id = hellas_kernel::channel_id(network, payment_edge, payment_terms_hash);
        Ok(Self {
            network,
            payment_edge,
            payment_terms,
            payment_terms_hash,
            channel_policy,
            id,
        })
    }

    /// Returns the channel id: the value every record carries and every
    /// digest binds.
    pub const fn id(&self) -> Digest {
        self.id
    }

    /// Returns the network this channel's authorizations are bound to.
    pub const fn network(&self) -> NetworkId {
        self.network
    }

    /// Returns the payment edge.
    pub const fn payment_edge(&self) -> EdgeId {
        self.payment_edge
    }

    /// Returns the payment terms commitment.
    pub const fn payment_terms_hash(&self) -> TermsHash {
        self.payment_terms_hash
    }

    /// Returns the payment terms.
    pub const fn payment_terms(&self) -> &ChannelTerms {
        &self.payment_terms
    }

    /// Derives all deadlines from this proposal's signed finalized anchor.
    pub fn deadlines(
        &self,
        authorization: &WorkAuthorization,
    ) -> Result<WorkJobDeadlines, PaidWorkError> {
        self.payment_terms
            .timing
            .deadlines(authorization.anchor.height, self.payment_terms.horizon)
            .ok_or(PaidWorkError::Mismatch {
                field: "job deadlines do not fit before the admission horizon",
            })
    }

    /// Returns the credit policy this channel's terms commit to.
    pub const fn channel_policy(&self) -> &PaidChannelPolicy {
        &self.channel_policy
    }

    pub const fn signer(&self, side: Side) -> Key {
        self.payment_terms.parties.get(side).signer()
    }

    pub fn job_consent(&self, work_id: Digest, side: Side) -> PayloadHash {
        hellas_kernel::consent_digest(
            self.network,
            signing_hash(work_id),
            side,
            hellas_kernel::Authority::Signer,
        )
    }

    pub(crate) fn network_bytes(&self) -> EncodedNetwork {
        EncodedNetwork::new(self.network)
    }
}

// ── Digests ───────────────────────────────────────────────────────────

/// Returns the commitment that occupies
/// `ChannelTerms.private_policy_commitment`.
///
/// Salted, because the credit domain is small enough to enumerate: an
/// unsalted commitment to two integers is a commitment anyone can invert
/// by guessing.
pub fn private_policy_commitment(
    network: NetworkId,
    salt: &[u8; 32],
    policy: &PaidChannelPolicy,
) -> [u8; 32] {
    let network_bytes = EncodedNetwork::new(network);
    xh(
        PAID_CHANNEL_POLICY,
        &[network_bytes.as_slice(), salt, &policy.encode()],
    )
    .into_bytes()
}

/// Returns the `work_id`: the digest both parties sign to accept a job.
pub fn work_id(channel: &PaidChannel, authorization: &WorkAuthorization) -> Digest {
    authorization.work_id(channel.network(), channel.id())
}

/// Returns the digest the provider signs to deliver a result.
pub fn result_digest(channel: &PaidChannel, result: &WorkResult) -> Digest {
    result.digest(channel.network(), channel.id())
}

/// Returns the digest the client signs beside its certificate.
pub fn payment_binding_digest(channel: &PaidChannel, binding: &PaymentBindingV1) -> Digest {
    let network_bytes = channel.network_bytes();
    xh(
        PAYMENT_BINDING,
        &[
            network_bytes.as_slice(),
            channel.id.as_bytes(),
            &binding.encode(),
        ],
    )
}

/// Returns the digest the client signs to ask for one job's plaintext.
///
/// Four things, and each is load-bearing. The network and the channel,
/// because a signature is only ever about one channel of one network.
/// The `work_id`, because it is the job whose answer is being asked
/// for. The domain string above, because it is the action — a
/// signature made to pay for a job is not a signature to be handed the
/// job. And the connection's TLS exporter, because it is what makes
/// this unreplayable: the value is derived from the live QUIC session
/// and is known to exactly its two ends, so a request lifted off one
/// connection authorises nothing on another.
///
/// A `work_id` is not any of that. It is in the client's logs, it is
/// the first thing a provider learns from a proposal, and it names a
/// job rather than granting anything about it.
#[must_use]
pub fn delivery_request_digest(
    channel: &PaidChannel,
    work_id: Digest,
    exporter: &[u8; 32],
) -> Digest {
    bound_delivery_request_digest(channel.network(), channel.id(), work_id, exporter)
}

/// The shared digest domain, bound to a funding-separated channel identity.
pub fn bound_delivery_request_digest(
    network: NetworkId,
    channel: Digest,
    work_id: Digest,
    exporter: &[u8; 32],
) -> Digest {
    let network_bytes = EncodedNetwork::new(network);
    xh(
        DELIVERY_REQUEST,
        &[
            network_bytes.as_slice(),
            channel.as_bytes(),
            work_id.as_bytes(),
            exporter,
        ],
    )
}

// ── Checks ────────────────────────────────────────────────────────────

/// Returns the kernel payload hash one of this module's digests is
/// signed as.
///
/// A digest and a payload hash are both 32 bytes, and a signature is
/// over the second. Written once so no call site re-wraps it, and so
/// the two spellings cannot drift apart.
#[must_use]
pub const fn signing_hash(digest: Digest) -> PayloadHash {
    PayloadHash::from_bytes(digest.into_bytes())
}

// ── Carrying a transcript ─────────────────────────────────────────────

/// Canonical signed-envelope bytes named by the receipt's transcript reference.
pub fn encode_transcript(transcript: &[OutputEventEnvelope]) -> Result<Vec<u8>, PaidWorkError> {
    canonical_dag_cbor(&transcript).map_err(|error| PaidWorkError::Transcript(error.to_string()))
}

/// Reads a transcript back, refusing anything over `budget`.
///
/// `budget` is the caller's spool bound. It is checked against the input
/// before a byte is decoded, because the decoder allocates from what the
/// bytes claim and a bound applied afterwards would already have paid
/// for the claim.
///
/// # Errors
///
/// [`PaidWorkError::OverEnvelope`] above `budget`, and
/// [`PaidWorkError::Transcript`] when the bytes are not a transcript.
pub fn decode_transcript(
    bytes: &[u8],
    budget: usize,
) -> Result<Vec<OutputEventEnvelope>, PaidWorkError> {
    let actual = u64::try_from(bytes.len()).map_err(|_| PaidWorkError::Overflow {
        field: "transcript length",
    })?;
    let limit = u64::try_from(budget).map_err(|_| PaidWorkError::Overflow {
        field: "transcript budget",
    })?;
    if actual > limit {
        return Err(PaidWorkError::OverEnvelope {
            field: "transcript length",
            actual,
            limit,
        });
    }
    decode_dag_cbor(bytes).map_err(|error| PaidWorkError::Transcript(error.to_string()))
}

/// Checks that a result answers the accepted job, and returns its
/// digest.
pub fn check_result(
    channel: &PaidChannel,
    work_id: Digest,
    result: &WorkResult,
) -> Result<Digest, PaidWorkError> {
    if result.work_id.as_bytes() != work_id.as_bytes() {
        return Err(PaidWorkError::Mismatch { field: "work_id" });
    }
    Ok(result_digest(channel, result))
}

/// Builds the one payment a delivered result may be settled by: the
/// certificate consensus will see, and the private binding that says
/// what it bought.
///
/// This is the only way either is made, and the two are made together
/// because neither is checkable without the other. A certificate alone
/// is a number, and a binding alone names a certificate that need not
/// exist. Both endpoints call this — the client to build what it signs,
/// [`CreditLedger::credit_payment`] to rebuild what it is handed — so
/// a rule enforced by construction here cannot be enforced differently
/// by the two of them.
///
/// Nothing it produces is a function of anything but the channel, the
/// job, and `credited`. In particular there is no price argument: the
/// price is the one the authorization both parties signed fixes, and a
/// caller that could pass another would be a caller that could set it.
///
/// It builds a payment for whatever `credited` it is given, and will
/// therefore build a second payment for a job that already has one.
/// Nothing here can tell the two apart, and nothing here tries:
/// [`CreditLedger::credit_payment`] is where a job is paid for at most
/// once.
///
/// The payer's cap is committed in the channel terms.
/// # Errors
///
/// [`PaidWorkError::Mismatch`] when the result does not answer this
/// authorization, [`PaidWorkError::Overflow`] when the cumulative would
/// wrap, and [`PaidWorkError::OverCapacity`] when it would exceed what
/// this edge can settle.
pub fn next_payment(
    channel: &PaidChannel,
    authorization: &WorkAuthorization,
    result: &WorkResult,
    credited: u64,
) -> Result<(LaneCert, PaymentBindingV1), PaidWorkError> {
    if result.outcome != WorkResultOutcome::Finished {
        return Err(PaidWorkError::Mismatch {
            field: "failed result is not payable",
        });
    }

    let work_id = work_id(channel, authorization);
    let result_digest = check_result(channel, work_id, result)?;
    let cumulative = credited
        .checked_add(authorization.price)
        .ok_or(PaidWorkError::Overflow {
            field: "earned cumulative",
        })?;
    let payer = authorization.worker.other();
    let capacity = channel.payment_terms.side[payer.index()].cap;
    if cumulative > capacity {
        return Err(PaidWorkError::OverCapacity {
            cumulative,
            capacity,
        });
    }
    let certificate = LaneCert {
        edge: channel.payment_edge,
        terms_hash: channel.payment_terms_hash,
        payer,
        cumulative,
    };
    let binding = PaymentBindingV1 {
        work_id,
        result_digest,
        certificate_digest: certificate.digest(channel.network),
    };
    Ok((certificate, binding))
}

/// What one endpoint has already credited, and lost, on one channel.
///
/// Every open job holds its price against the channel's limits until its
/// terminal, and the terminal moves that reservation to exactly one of two
/// places. A banked payment increases the credited cumulative. Local release
/// without payment through the deadline consumes both credit limits, even
/// when the remote transport disconnected before delivering the terminal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreditLedger {
    credited_cumulative: u64,
    released_unpaid: u64,
}

impl CreditLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restores totals checked against the retained terminals.
    #[must_use]
    pub const fn restore(credited_cumulative: u64, released_unpaid: u64) -> Self {
        Self {
            credited_cumulative,
            released_unpaid,
        }
    }

    pub const fn credited_cumulative(&self) -> u64 {
        self.credited_cumulative
    }

    pub(crate) fn confirm(&mut self, cumulative: u64) {
        self.credited_cumulative = self.credited_cumulative.max(cumulative);
    }

    /// Price of locally released results still unpaid after a timely observation.
    pub const fn released_unpaid(&self) -> u64 {
        self.released_unpaid
    }

    pub(crate) const fn charge_unpaid_release(&mut self, price: u64) {
        self.released_unpaid = self.released_unpaid.saturating_add(price);
    }

    /// Checks that a certificate and its binding pay for exactly this
    /// job, and credits it if they do.
    ///
    /// This is the join between the private evidence and the one number
    /// consensus sees, and it is the only place the two meet. It
    /// establishes that the certificate the client is about to sign —
    /// or that a provider is about to bank — settles this channel's
    /// credited total plus exactly one job's authorized price, for a
    /// result the provider signed against exactly that job.
    ///
    /// What the caller still owns: keeping this ledger — one per
    /// channel, across restarts — and verifying the client's signatures
    /// over the binding and over the certificate. This function reads
    /// bodies, never signatures.
    ///
    /// # Errors
    ///
    /// [`PaidWorkError::Mismatch`] when the binding or the certificate is
    /// not the one this job at this ledger position produces, and
    /// whatever [`next_payment`] refuses about the job itself.
    pub fn credit_payment(
        &mut self,
        channel: &PaidChannel,
        authorization: &WorkAuthorization,
        result: &WorkResult,
        binding: &PaymentBindingV1,
        certificate: &LaneCert,
    ) -> Result<(), PaidWorkError> {
        let (expected_certificate, expected_binding) =
            next_payment(channel, authorization, result, self.credited_cumulative)?;

        let expected = [
            (
                "certificate edge",
                certificate.edge == expected_certificate.edge,
            ),
            (
                "certificate terms",
                certificate.terms_hash == expected_certificate.terms_hash,
            ),
            (
                "certificate payer",
                certificate.payer == expected_certificate.payer,
            ),
            (
                "certificate cumulative",
                certificate.cumulative == expected_certificate.cumulative,
            ),
            (
                "binding work_id",
                binding.work_id.as_bytes() == expected_binding.work_id.as_bytes(),
            ),
            (
                "binding result_digest",
                binding.result_digest.as_bytes() == expected_binding.result_digest.as_bytes(),
            ),
            (
                "binding certificate_digest",
                binding.certificate_digest.as_bytes()
                    == expected_binding.certificate_digest.as_bytes(),
            ),
        ];
        for (field, holds) in expected {
            if !holds {
                return Err(PaidWorkError::Mismatch { field });
            }
        }

        self.credited_cumulative = expected_certificate.cumulative;
        Ok(())
    }
}
pub(crate) fn check_fixed_price(price: u64) -> Result<(), PaidWorkError> {
    if price == 0 {
        return Err(PaidWorkError::PolicyZero {
            field: "fixed_price",
        });
    }
    Ok(())
}

pub(crate) fn versioned_record_digest(
    domain: &[u8],
    network: NetworkId,
    channel: Digest,
    bytes: &[u8],
) -> Digest {
    xh(
        domain,
        &[
            EncodedNetwork::new(network).as_slice(),
            channel.as_bytes(),
            bytes,
        ],
    )
}

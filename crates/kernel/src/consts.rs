#![allow(clippy::redundant_pub_crate)]

//! All chain-version constants in one place.
//!
//! Changing any value here is a **protocol-incompatible change**. Every
//! deployment must agree on these, and every Xet commitment computed
//! by the kernel depends on them — coin ids, edge ids, terms commitments,
//! and close hashes would all shift under a different choice of sizes
//! or domain separators.
//!
//! Group by area; document each constant's role; never inline a "magic
//! number" that lives here.

// ── Identifier and hash sizes (bytes) ─────────────────────────────────

/// Length of every kernel hash output. Xet produces a 32-byte
/// digest; every commitment ([`crate::TermsHash`], [`crate::PayloadHash`])
/// and every derived identifier ([`crate::CoinId`], [`crate::EdgeId`],
/// [`crate::BlockHash`]) is this size.
pub(crate) const HASH_LENGTH: usize = 32;

/// Length of a kernel object identifier. Equal to [`HASH_LENGTH`] because
/// every id is derived as a Xet commitment over canonical fields.
pub(crate) const ID_LENGTH: usize = HASH_LENGTH;

/// Length of a compressed settlement key. 33 bytes is the SEC1
/// compressed form (`02` / `03` prefix byte plus the 32-byte
/// x-coordinate) used by native secp256k1 keys and passkey P-256 keys.
pub(crate) const KEY_LENGTH: usize = 33;

/// Length of each P-256 affine coordinate and compact signature scalar.
pub(crate) const P256_COORDINATE_LENGTH: usize = 32;

/// Length of a compact ECDSA settlement signature: `r ‖ s`, 32 bytes
/// each, no DER framing.
pub(crate) const SIG_LENGTH: usize = 64;

/// Maximum bytes of `authenticatorData || clientDataJSON` carried by one
/// `WebAuthn` authorization assertion.
///
/// Mirrors Tempo's 2 KiB bound: large enough for browser-produced
/// assertion metadata, small enough to keep every kernel transaction
/// payload statically bounded.
pub const MAX_WEBAUTHN_DATA_LENGTH: usize = 2048;

// ── Operation bounds ──────────────────────────────────────────────────

/// Maximum coins that can fund one party in a v1 edge open.
///
/// Four inputs per party covers the expected one-or-two-coin channel
/// open while keeping validation fully bounded. Raising this changes
/// operation shape, resource costs, and model bounds, so it is a
/// chain-version change.
pub const MAX_PARTY_INPUTS: usize = 4;

/// Maximum coins that can fund one v1 edge open. Equals
/// `2 * MAX_PARTY_INPUTS`.
pub const MAX_EDGE_INPUTS: usize = MAX_PARTY_INPUTS * 2;

/// Maximum coins that can be produced by one v1 edge close.
///
/// Four outputs leave room for both sides and their two
/// splits without making every close pay for an unbounded payout
/// fanout. Raising this is also a chain-version change.
pub const MAX_EDGE_OUTPUTS: usize = 4;

// ── Work-channel bounds ───────────────────────────────────────────────

/// The skew bound: furthest a certified block's timestamp may lead real
/// time.
///
/// A validator holds its verdict on a block until its own clock is within
/// this bound of the block's timestamp. It waits rather than rejects, so
/// every honest validator reaches the same verdict whatever its clock.
pub const MAX_BLOCK_TIME_LEAD_MS: u64 = 5_000;

/// Maximum distance between the first and last valid heights of a signed close intent.
pub const MAX_START_VALIDITY_BLOCKS: u64 = 64;

// ── Registry bounds ───────────────────────────────────────────────────

/// Value bytes one registry chunk carries.
///
/// Chosen so a whole encoded chunk stays inside the payload area the
/// chain's stored object already reserves for an edge: widening it past
/// that would grow every stored object, coins and edges included, for
/// state only the registry uses.
pub const REGISTRY_CHUNK_DATA_CAPACITY: usize = 120;

/// Chunks one registry value may be split into.
///
/// `chunk_index` and `chunk_count` are single bytes, so this is the
/// representable limit rather than a policy choice.
pub const MAX_REGISTRY_CHUNKS: usize = u8::MAX as usize;

/// A paid-channel transition writes at most one registry slot per operation.
pub const MAX_REGISTRY_MUTATIONS: usize = 1;

// ── Domain separators (Xet binding prefixes) ─────────────────────────
//
// Every kernel hash is the Xet file hash of `domain ‖ canonical_bytes`
// where `domain` is one of the byte strings below. Changing any of
// these strings breaks compatibility with every previously-committed
// hash.

/// Prefix for genesis coin id derivation. Input: allocation index (u32).
pub(crate) const COIN_GENESIS: &[u8] = b"hellas.edge.genesis.v1";

/// Prefix for payout coin id derivation. Inputs: edge id, output index,
/// owner key.
pub(crate) const COIN_PAYOUT: &[u8] = b"hellas.edge.coin.v1";

/// Prefix for edge id derivation. Inputs: terms hash and each side's funding IDs in A/B order.
pub(crate) const EDGE_OPEN: &[u8] = b"hellas.edge.edge.v1";

/// Prefix for open payload hash. Inputs: edge id (which already binds
/// funding ids and terms hash via [`Self::EDGE_OPEN`] domain separation).
/// Both sides sign the open payload, binding their slots on paid channels.
pub(crate) const OPEN: &[u8] = b"hellas.edge.open.v1";

/// Prefix for close payload hash. Inputs: edge id, close kind tag,
/// terms hash, payouts.
pub(crate) const CLOSE: &[u8] = b"hellas.edge.close.v1";

/// Prefix for the basic-terms commitment. Inputs: protocol code,
/// parties (each `{ owner, signer, payout_delegate }`), timeout height,
/// timeout payouts.
pub(crate) const TERMS_BASIC: &[u8] = b"hellas.terms.basic.v2";

/// Prefix for the payload hash an owner signs to reshape its coins.
/// Inputs: network id, then the canonical reshape body — its input ids
/// and its output payouts.
pub(crate) const OWNER_RESHAPE: &[u8] = b"hellas.owner.reshape.v2";

/// Prefix for reshape output coin id derivation. Inputs: network id, the
/// complete input id list, output index, output owner.
///
/// The inputs are what make the ids fresh: every input is consumed by the
/// reshape, so no later reshape can name the same list, and a replayed
/// one fails on its first missing input before it could collide.
pub(crate) const COIN_RESHAPE: &[u8] = b"hellas.owner.coin.v2";

/// Prefix for registry chunk id derivation. Inputs: network id,
/// namespace tag, logical key, chunk index.
///
/// Registry ids are the one derived identifier that commits to the
/// network. The rule in [`crate::NetworkId`] exempts ids because an id
/// only has meaning inside one network's state; that still holds, and
/// the network here buys nothing against replay. It is in the preimage
/// because the design fixes this derivation, and changing it later would
/// move every stored chunk.
pub(crate) const REGISTRY_CHUNK_ID: &[u8] = b"hellas.registry.chunk-id.v2";

/// Prefix for the deterministic signature placeholder used by tests and
/// modelling. Inputs: half index (0 or 1), key, close hash.
#[cfg(any(test, feature = "placeholders"))]
pub(crate) const SIG_PLACEHOLDER: &[u8] = b"hellas.sig.placeholder.v1";

/// Maximum prepaid channel lifetime in finalized blocks.
pub const MAX_EDGE_LIFETIME_BLOCKS: u64 = 1_000_000;

/// Domain for the canonical symmetric channel terms commitment.
pub(crate) const CHANNEL_TERMS_DOMAIN: &[u8] = b"hellas.terms.channel.v1";

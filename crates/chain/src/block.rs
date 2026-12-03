//! The canonical block codec and validation used by the shared execution application.

use crate::domain::{MAX_TXS_PER_BLOCK, PublicKey, Transaction};
use bytes::{Buf, BufMut};
use commonware_codec::{
    Encode, EncodeSize, Error as CodecError, Read, ReadExt, ReadRangeExt, Write,
};
use commonware_consensus::{
    Block, CertifiableBlock, Heightable,
    simplex::types::Context,
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::{Digest as _, Digestible, Hasher, Sha256, sha256::Digest};
use commonware_storage::{mmr, qmdb::sync::Target};

/// The QMDB sync target a block commits to.
///
/// Lives here rather than beside the database because it is part of the
/// block's encoding: a reader that can decode a block can decode this,
/// and a process that decodes blocks need not link a database to do it.
pub type UtxoSyncTarget = Target<mmr::Family, Digest>;

#[cfg(feature = "full-node")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ValidationError {
    #[error("context mismatch")]
    ContextMismatch,
    #[error("parent mismatch: parsed={parsed:?} expected={expected:?}")]
    ParentMismatch { parsed: Digest, expected: Digest },
    #[error("height mismatch: parsed={parsed} expected={expected}")]
    HeightMismatch { parsed: Height, expected: Height },
    #[error("timestamp {timestamp} exceeds local upper bound {latest}")]
    TimestampTooFarAhead { timestamp: u64, latest: u64 },
    #[error("timestamp before parent: timestamp={timestamp} parent_timestamp={parent_timestamp}")]
    TimestampRegression {
        timestamp: u64,
        parent_timestamp: u64,
    },
}

#[derive(Debug, Clone)]
pub struct HellasBlock {
    context: Context<Digest, PublicKey>,
    parent: Digest,
    height: Height,
    timestamp: u64,
    state_root: Digest,
    owner_root: [u8; 32],
    sync_target: UtxoSyncTarget,
    txs: Vec<Transaction>,
}

impl HellasBlock {
    /// Root of the authenticated owner summary/holdings tree, covered by canonical block bytes.
    pub const fn owner_root(&self) -> [u8; 32] {
        self.owner_root
    }

    pub fn with_owner_root(mut self, owner_root: [u8; 32]) -> Self {
        self.owner_root = owner_root;
        self
    }

    pub fn genesis(
        leader: PublicKey,
        state_root: Digest,
        sync_target: UtxoSyncTarget,
        genesis: Digest,
    ) -> Self {
        Self {
            context: Context {
                round: Round::new(Epoch::zero(), View::zero()),
                leader,
                parent: (View::zero(), Digest::EMPTY),
            },
            // Height zero anchors the history to the provisioned genesis document.
            parent: genesis,
            height: Height::zero(),
            timestamp: 0,
            state_root,
            owner_root: [0; 32],
            sync_target,
            txs: Vec::new(),
        }
    }

    pub fn new(
        context: Context<Digest, PublicKey>,
        parent: Digest,
        height: Height,
        timestamp: u64,
        state_root: Digest,
        sync_target: UtxoSyncTarget,
        txs: Vec<Transaction>,
    ) -> Self {
        Self {
            context,
            parent,
            height,
            timestamp,
            state_root,
            owner_root: [0; 32],
            sync_target,
            txs,
        }
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn state_root(&self) -> Digest {
        self.state_root
    }

    pub fn sync_target(&self) -> UtxoSyncTarget {
        self.sync_target.clone()
    }

    pub fn txs(&self) -> &[Transaction] {
        &self.txs
    }

    /// The proposer-side check inside `StatefulApplication::verify`. A
    /// follower never runs it: it ingests blocks that already carry a
    /// finalization certificate, checked by `ConsensusVerifier`, so the
    /// context/height/timestamp agreement is already settled by the
    /// quorum that signed them. Validators check the upper bound against
    /// their local clock before signing.
    #[cfg(feature = "full-node")]
    pub(crate) fn validate(
        &self,
        expected_context: &Context<Digest, PublicKey>,
        expected_height: Height,
        expected_parent: Digest,
        parent_timestamp: u64,
        now_ms: u64,
    ) -> Result<(), ValidationError> {
        if &self.context != expected_context {
            return Err(ValidationError::ContextMismatch);
        }
        if self.parent != expected_parent {
            return Err(ValidationError::ParentMismatch {
                parsed: self.parent,
                expected: expected_parent,
            });
        }
        if self.height != expected_height {
            return Err(ValidationError::HeightMismatch {
                parsed: self.height,
                expected: expected_height,
            });
        }
        if self.timestamp < parent_timestamp {
            return Err(ValidationError::TimestampRegression {
                timestamp: self.timestamp,
                parent_timestamp,
            });
        }
        let latest = now_ms.saturating_add(hellas_kernel::MAX_BLOCK_TIME_LEAD_MS);
        if self.timestamp > latest {
            return Err(ValidationError::TimestampTooFarAhead {
                timestamp: self.timestamp,
                latest,
            });
        }
        Ok(())
    }
}

impl Heightable for HellasBlock {
    fn height(&self) -> Height {
        self.height
    }
}

impl Digestible for HellasBlock {
    type Digest = Digest;

    fn digest(&self) -> Self::Digest {
        Sha256::hash(&self.encode())
    }
}

impl Block for HellasBlock {
    fn parent(&self) -> Self::Digest {
        self.parent
    }
}

impl CertifiableBlock for HellasBlock {
    type Context = Context<Digest, PublicKey>;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}

impl EncodeSize for HellasBlock {
    fn encode_size(&self) -> usize {
        4 + 32
            + self.context.encode_size()
            + self.parent.encode_size()
            + self.height.encode_size()
            + self.timestamp.encode_size()
            + self.state_root.encode_size()
            + self.sync_target.encode_size()
            + self.txs.encode_size()
    }
}

impl Write for HellasBlock {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(b"HLS3");
        self.context.write(buf);
        self.parent.write(buf);
        self.height.write(buf);
        self.timestamp.write(buf);
        self.state_root.write(buf);
        buf.put_slice(&self.owner_root);
        self.sync_target.write(buf);
        self.txs.write(buf);
    }
}

impl Read for HellasBlock {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        if <[u8; 4]>::read(buf)? != *b"HLS3" {
            return Err(CodecError::Invalid(
                "HellasBlock",
                "unsupported block format; devnet reset required",
            ));
        }
        let context = Context::read(buf)?;
        let parent = Digest::read(buf)?;
        let height = Height::read(buf)?;
        let timestamp = u64::read(buf)?;
        let state_root = Digest::read(buf)?;
        let owner_root = <[u8; 32]>::read(buf)?;
        let sync_target = UtxoSyncTarget::read(buf)?;
        let txs = Vec::<Transaction>::read_range(buf, 0..=MAX_TXS_PER_BLOCK)?;
        Ok(Self {
            context,
            parent,
            height,
            timestamp,
            state_root,
            owner_root,
            sync_target,
            txs,
        })
    }
}

// Validation is shared by both execution roles.
#[cfg(all(test, feature = "full-node"))]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_storage::{merkle::Location, mmr};
    use commonware_utils::non_empty_range;

    fn context() -> Context<Digest, PublicKey> {
        Context {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: ed25519::PrivateKey::from_seed(0).public_key(),
            parent: (View::zero(), Digest::EMPTY),
        }
    }

    fn block(timestamp: u64) -> HellasBlock {
        let context = context();
        let sync_target = UtxoSyncTarget::new(
            Digest::EMPTY,
            non_empty_range!(
                Location::<mmr::Family>::new(0),
                Location::<mmr::Family>::new(1)
            ),
        );
        HellasBlock::new(
            context,
            Digest::EMPTY,
            Height::new(1),
            timestamp,
            Digest::EMPTY,
            sync_target,
            Vec::new(),
        )
    }

    #[test]
    fn validate_bounds_timestamp_by_parent_and_local_lead() {
        let context = context();
        let validate = |timestamp, parent_timestamp| {
            block(timestamp).validate(
                &context,
                Height::new(1),
                Digest::EMPTY,
                parent_timestamp,
                10_000,
            )
        };

        assert_eq!(validate(10_000, 10_000), Ok(()));
        assert_eq!(validate(15_000, 10_000), Ok(()));
        for timestamp in [15_001, u64::MAX] {
            assert_eq!(
                validate(timestamp, 10_000),
                Err(ValidationError::TimestampTooFarAhead {
                    timestamp,
                    latest: 15_000
                })
            );
        }
        assert_eq!(
            validate(9_999, 10_000),
            Err(ValidationError::TimestampRegression {
                timestamp: 9_999,
                parent_timestamp: 10_000,
            })
        );
    }
}

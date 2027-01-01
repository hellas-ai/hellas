//! The coins an owner split off for paid channels, as rows of the home database.
use super::store::{Setups, array};
use super::*;
use crate::model::work::encode_kernel;
use hellas_kernel::{CoinId, Decode as _, Key, Reshape};
use hellas_private::FileLock;
use hellas_storage::Transaction as _;
use hellas_wire::peers::PeerId;
use sqlx::{SqliteConnection, query_file, query_file_as, query_file_scalar};
use std::collections::BTreeSet;

/// The application's own name for an amount it approved.
pub type Reservation = [u8; 16];

/// The coins one owner splits off on one chain for `signer` to spend on
/// channels. One process at a time holds the owner's.
#[derive(Debug)]
pub struct Wallet {
    setups: Setups,
    owner: Key,
    signer: Key,
    _lease: FileLock,
}

/// A coin the owner signed to split off for a channel with one provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundingSplit {
    /// The first output of `split`.
    pub coin: CoinId,
    pub reservation: Option<Reservation>,
    pub split: Reshape,
    /// The newest finalized block the split was checked at.
    pub seen: (u64, [u8; 32]),
}

impl Setups {
    /// Claims the coins `owner` splits off for `signer` to open these channels.
    pub fn wallet(&self, owner: Key, signer: Key) -> Result<Wallet, WorkStoreError> {
        let [chain, name] = [self.chain(), &owner.to_bytes()[..]].map(hex::encode);
        let name = format!("wallet-{chain}-{name}");
        Ok(Wallet {
            setups: self.clone(),
            owner,
            signer,
            _lease: self.database().lease(&name)?,
        })
    }

    /// The openings funded with an amount the application approved, and that
    /// amount.
    pub async fn reserved(
        &self,
        owner: Key,
        signer: Key,
    ) -> Result<Vec<(Reservation, u64, SetupState)>, WorkStoreError> {
        let mut reserved = Vec::new();
        let Some(mut db) = self.database().read().await? else {
            return Ok(reserved);
        };
        let (chain, owner, signer) = (self.chain(), owner.to_bytes(), signer.to_bytes());
        let (owner, signer) = (owner.as_slice(), signer.as_slice());
        for row in query_file!("queries/paid_funding_used.sql", chain, owner, signer)
            .fetch_all(&mut *db)
            .await?
        {
            let amount = reshape(&row.split)?.outputs().as_slice()[0].value();
            let opening = SetupId::from_bytes(array(row.setup)?);
            let opening = self.load(&mut db, opening).await?;
            let opening = opening.ok_or(SetupStateError::Missing)?;
            reserved.push((array(row.reservation)?, amount, opening));
        }
        Ok(reserved)
    }

    /// Records that `opening` spends the coins it is funded with.
    pub(super) async fn spend(
        &self,
        db: &mut SqliteConnection,
        opening: &SetupState,
    ) -> Result<(), WorkStoreError> {
        let id = opening.setup_id();
        let (chain, setup) = (self.chain(), id.as_bytes().as_slice());
        for coin in opening.bundle().funding().get(Side::A).iter() {
            let coin = coin.to_bytes();
            let coin = coin.as_slice();
            query_file!("queries/paid_funding_use.sql", setup, chain, coin)
                .execute(&mut *db)
                .await?;
        }
        Ok(())
    }
}

struct SplitRow {
    coin: Vec<u8>,
    reservation: Option<Vec<u8>>,
    split: Vec<u8>,
    seen_height: i64,
    seen_payload: Vec<u8>,
}

impl SplitRow {
    fn split(self) -> Result<FundingSplit, SetupStateError> {
        Ok(FundingSplit {
            coin: CoinId::from_bytes(array(self.coin)?),
            reservation: self.reservation.map(array).transpose()?,
            split: reshape(&self.split)?,
            seen: (self.seen_height.cast_unsigned(), array(self.seen_payload)?),
        })
    }
}

fn reshape(stored: &[u8]) -> Result<Reshape, SetupStateError> {
    Reshape::decode_exact(stored).map_err(|_| SetupStateError::Malformed)
}

impl Wallet {
    #[must_use]
    pub const fn setups(&self) -> &Setups {
        &self.setups
    }

    /// The split for `provider` that no opening spends yet.
    pub async fn waiting(&self, provider: PeerId) -> Result<Option<FundingSplit>, WorkStoreError> {
        // A write transaction waits for a save its caller gave up on.
        let mut tx = self.setups.database().write().await?;
        let (chain, owner, signer) = (
            self.setups.chain(),
            self.owner.to_bytes(),
            self.signer.to_bytes(),
        );
        let (owner, signer) = (owner.as_slice(), signer.as_slice());
        let provider = provider.as_bytes().as_slice();
        let row = query_file_as!(
            SplitRow,
            "queries/paid_funding_waiting.sql",
            chain,
            owner,
            signer,
            provider
        )
        .fetch_optional(tx.connection())
        .await?;
        Ok(row.map(SplitRow::split).transpose()?)
    }

    /// Saves a split the owner signed, before anyone else can see it.
    pub async fn save(
        &self,
        provider: PeerId,
        signed: &FundingSplit,
    ) -> Result<(), WorkStoreError> {
        let (chain, coin) = (self.setups.chain(), signed.coin.to_bytes());
        let (owner, signer) = (self.owner.to_bytes(), self.signer.to_bytes());
        let (coin, owner, signer) = (coin.as_slice(), owner.as_slice(), signer.as_slice());
        let provider = provider.as_bytes().as_slice();
        let reservation = signed.reservation.as_ref().map(Reservation::as_slice);
        let split = encode_kernel(&signed.split);
        let height = signed.seen.0.cast_signed();
        let payload = signed.seen.1.as_slice();
        let mut tx = self.setups.database().write().await?;
        query_file!(
            "queries/paid_funding_save.sql",
            chain,
            coin,
            owner,
            signer,
            provider,
            reservation,
            split,
            height,
            payload
        )
        .execute(tx.connection())
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Records what block `seen` showed of a split: that its coin is there for
    /// an opening, or that none will spend it.
    pub async fn checked(
        &self,
        coin: CoinId,
        seen: (u64, [u8; 32]),
        dropped: bool,
    ) -> Result<(), WorkStoreError> {
        let (chain, coin) = (self.setups.chain(), coin.to_bytes());
        let (height, payload) = (seen.0.cast_signed(), seen.1.as_slice());
        let coin = coin.as_slice();
        let mut tx = self.setups.database().write().await?;
        query_file!(
            "queries/paid_funding_seen.sql",
            height,
            payload,
            dropped,
            chain,
            coin
        )
        .execute(tx.connection())
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The owner's coins that a split or an opening may still spend, whichever
    /// signer it is for, and the newest block that decided about any: an older
    /// one can show coins that a split or a channel has spent.
    pub async fn held(&self) -> Result<(BTreeSet<CoinId>, u64), WorkStoreError> {
        let mut held = BTreeSet::new();
        let Some(mut db) = self.setups.database().read().await? else {
            return Ok((held, 0));
        };
        let (chain, owner) = (self.setups.chain(), self.owner.to_bytes());
        let owner = owner.as_slice();
        for row in query_file!("queries/paid_funding_held.sql", chain, owner)
            .fetch_all(&mut *db)
            .await?
        {
            held.insert(CoinId::from_bytes(array(row.coin)?));
            held.extend(reshape(&row.split)?.inputs().iter().copied());
        }
        // Read last, to cover everything that no longer holds its coins.
        let seen = query_file_scalar!("queries/paid_funding_last_seen.sql", chain, owner)
            .fetch_one(&mut *db)
            .await?
            .map_or(0, i64::cast_unsigned);
        Ok((held, seen.max(self.setups.last_opened().await?)))
    }

    /// Whether a split was already signed under `reservation`.
    pub async fn is_reserved(&self, reservation: Reservation) -> Result<bool, WorkStoreError> {
        let Some(mut db) = self.setups.database().read().await? else {
            return Ok(false);
        };
        let (chain, owner, signer) = (
            self.setups.chain(),
            self.owner.to_bytes(),
            self.signer.to_bytes(),
        );
        let (owner, signer) = (owner.as_slice(), signer.as_slice());
        let reservation = reservation.as_slice();
        Ok(query_file_scalar!(
            "queries/paid_funding_reserved.sql",
            chain,
            owner,
            signer,
            reservation
        )
        .fetch_one(&mut *db)
        .await?)
    }
}

//! A staged offer is a retryable handoff. Once the setup owns its exact
//! bytes, the wallet retains only indexed references and the close floor.
use super::store::Result;
use super::*;
use hellas_channel::{
    model::{bundle::SetupId, offer::SignedPaidOffer},
    work_store::facts::uint,
};
use hellas_client::ProviderAddress;
use hellas_kernel::Side;
use sqlx::{Connection, SqliteConnection, query_file, query_file_as};

pub(crate) struct Duty {
    pub provider: ProviderAddress,
    pub setup: SetupId,
    pub reservation: Option<Vec<u8>>,
    pub pending: Option<SignedPaidOffer>,
    pub channel: Option<Digest>,
    pub closed: Option<u64>,
    pub expired: Option<u64>,
}

struct DutyRow {
    setup: Vec<u8>,
    provider: Vec<u8>,
    address: String,
    reservation_id: Option<Vec<u8>>,
    pending: Option<Vec<u8>>,
    channel: Option<Vec<u8>>,
    closed: Option<Vec<u8>>,
    expired: Option<Vec<u8>>,
}

impl DutyRow {
    async fn lookup(db: &mut SqliteConnection, setup: SetupId) -> Result<Option<Self>> {
        Ok(query_file_as!(
            DutyRow,
            "queries/wallet_duties.sql",
            setup.as_bytes().as_slice(),
            None::<&str>,
            false
        )
        .fetch_optional(db)
        .await?)
    }

    fn decode(self, wallet: Wallet<'_>) -> Result<Duty> {
        let provider: ProviderAddress = self.address.parse().map_err(|_| INVALID)?;
        if self.provider != provider.node.as_bytes() {
            return Err(INVALID);
        }
        let setup = SetupId::from_bytes(fixed(&self.setup)?);
        let pending = self
            .pending
            .as_deref()
            .map(SignedPaidOffer::decode)
            .transpose()
            .map_err(|_| INVALID)?;
        if let Some(signed) = &pending
            && checked(wallet, provider, signed)? != setup
        {
            return Err(INVALID);
        }
        Ok(Duty {
            provider,
            setup,
            reservation: self.reservation_id,
            pending,
            channel: self
                .channel
                .as_deref()
                .map(fixed)
                .transpose()?
                .map(Digest::from_bytes),
            closed: self.closed.as_deref().map(uint).transpose()?,
            expired: self.expired.as_deref().map(uint).transpose()?,
        })
    }
}

impl<'a> Wallet<'a> {
    fn new(chain: &'a ChainDir, principal: PrincipalId, delegate: Key) -> Self {
        Self {
            chain,
            principal,
            delegate,
        }
    }

    async fn duty(
        self,
        db: &mut SqliteConnection,
        provider: ProviderAddress,
        setup: SetupId,
    ) -> Result<Duty> {
        let row = DutyRow::lookup(db, setup)
            .await?
            .ok_or(sqlx::Error::RowNotFound)?;
        if row.address != provider.to_string() {
            return Err(INVALID);
        }
        row.decode(self)
    }

    fn decode(self, rows: Vec<DutyRow>) -> Result<Vec<Duty>> {
        rows.into_iter().map(|row| row.decode(self)).collect()
    }
}

pub(crate) async fn duty(
    chain: &ChainDir,
    principal: PrincipalId,
    delegate: Key,
    provider: ProviderAddress,
    setup: SetupId,
) -> Result<Duty> {
    let wallet = Wallet::new(chain, principal, delegate);
    let mut db = wallet.read().await?.ok_or(INVALID)?;
    wallet.duty(&mut db, provider, setup).await
}

/// A single snapshot prevents a concurrent close from falling between the
/// active set and the provider's finalized high-water mark. Big-endian blobs
/// sort in unsigned order, including after the signed integer boundary.
pub(crate) async fn active_duties(
    chain: &ChainDir,
    principal: PrincipalId,
    delegate: Key,
    provider: ProviderAddress,
) -> Result<(Vec<Duty>, Option<u64>)> {
    let wallet = Wallet::new(chain, principal, delegate);
    let Some(mut db) = wallet.read().await? else {
        return Ok((Vec::new(), None));
    };
    let node = provider.node.as_bytes().as_slice();
    let address = provider.to_string();
    let mut tx = db.begin().await?;
    let rows = query_file_as!(DutyRow, "queries/wallet_duties.sql", node, address, true)
        .fetch_all(&mut *tx)
        .await?;
    let floor = query_file!("queries/wallet_floor.sql", node, address)
        .fetch_optional(&mut *tx)
        .await?
        .map(|row| uint(&row.height))
        .transpose()?;
    tx.commit().await?;
    Ok((wallet.decode(rows)?, floor))
}

pub(crate) async fn duties(
    chain: &ChainDir,
    principal: PrincipalId,
    delegate: Key,
    provider: Option<ProviderAddress>,
) -> Result<Vec<Duty>> {
    let wallet = Wallet::new(chain, principal, delegate);
    let Some(mut db) = wallet.read().await? else {
        return Ok(Vec::new());
    };
    let node = provider.as_ref().map(|p| p.node.as_bytes().as_slice());
    let address = provider.as_ref().map(ToString::to_string);
    let rows = query_file_as!(DutyRow, "queries/wallet_duties.sql", node, address, false)
        .fetch_all(&mut db)
        .await?;
    wallet.decode(rows)
}

/// The delegation a new quote must reuse. An unsigned one is dropped once it
/// expires at the certified `height`. Without a height the caller permits no
/// deposit, so no unsigned scope can be funded.
pub(crate) async fn pending_delegation(
    chain: &ChainDir,
    principal: PrincipalId,
    delegate: Key,
    provider: iroh::EndpointId,
    height: Option<u64>,
) -> Result<Option<CoinDelegation>> {
    let wallet = Wallet::new(chain, principal, delegate);
    let Some(mut db) = wallet.read().await? else {
        return Ok(None);
    };
    let Some(row) = Row::select(&mut db, Some(provider), None, None).await? else {
        return Ok(None);
    };
    let delegation = row.delegation()?;
    let live = row.signed.is_some() || !expired(delegation, height.unwrap_or(u64::MAX));
    Ok(live.then_some(delegation))
}

fn checked(
    wallet: Wallet<'_>,
    provider: ProviderAddress,
    signed: &SignedPaidOffer,
) -> Result<SetupId> {
    let proposal = &signed.offer().proposal;

    if proposal.network() != wallet.chain.network()
        || ProviderAddress::of(&signed.offer().provider).map_err(|_| INVALID)? != provider
        || crate::paid_client::check_client_party(proposal, wallet.principal, wallet.delegate)
            .is_err()
    {
        return Err(INVALID);
    }
    Ok(proposal.setup_id())
}

impl ClientOwner {
    #[cfg(feature = "integration-tests")]
    #[doc(hidden)]
    pub async fn stage_fixture(&self, signed: &SignedPaidOffer, claimed: bool) -> Result<()> {
        let provider = ProviderAddress::of(&signed.offer().provider).map_err(|_| INVALID)?;
        self.stage(provider, signed).await?;
        if claimed {
            let proposal = &signed.offer().proposal;
            self.claim(provider, proposal.setup_id(), proposal.funding())
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn stage(
        &self,
        provider: ProviderAddress,
        signed: &SignedPaidOffer,
    ) -> Result<()> {
        let _serial = self.serial.lock().await;
        stage(self.wallet(), provider, signed).await?;
        #[cfg(feature = "integration-tests")]
        step("offer");
        Ok(())
    }

    /// A certified, expired offer with its buyer coins still live can never
    /// consume them. Preserve both the reservation and its claims on retry.
    /// Only staging a replacement moves the unique binding off the old duty.
    pub(crate) async fn expire(
        &self,
        provider: ProviderAddress,
        signed: &SignedPaidOffer,
        snapshot: &hellas_chain::Verified<hellas_chain::WorkChannelSnapshot>,
    ) -> Result<()> {
        let wallet = self.wallet();
        let setup = checked(wallet, provider, signed)?;
        let proposal = &signed.offer().proposal;
        let coins = proposal.funding().get(Side::A).as_slice();
        let height = snapshot.block().height;
        if height < proposal.terms().horizon.get()
            || snapshot.query().edge != proposal.edge()
            || snapshot.edge().is_some()
            || coins.iter().any(|coin| {
                !snapshot.query().funding.contains(coin) || !snapshot.live_funding().contains(coin)
            })
        {
            return Err(ClientOwnerError::Record("unresolved expired offer funding"));
        }
        let _serial = self.serial.lock().await;
        let mut db = wallet.open(false).await?;
        let mut tx = db.begin().await?;
        let key = setup.as_bytes().as_slice();
        let duty = wallet.duty(&mut tx, provider, setup).await?;
        if duty.channel.is_some()
            || duty
                .pending
                .as_ref()
                .is_some_and(|pending| pending != signed)
        {
            return Err(INVALID);
        }
        if duty.expired.is_some() {
            tx.rollback().await?;
            return Ok(());
        }
        if let Some(id) = duty.reservation {
            let row = Row::get(&mut tx, &id).await?;
            let expected = if duty.pending.is_some() {
                "Pending"
            } else {
                "Offered"
            };
            if row.provider != provider.node.as_bytes()
                || coins != [CoinId::from_bytes(fixed(&row.coin)?)]
                || row.state != expected
            {
                return Err(INVALID);
            }
            row.signed(row.plan(wallet)?)?;
            row.transition(&mut tx, "Pending").await?;
        }
        let height = height.to_be_bytes();
        query_file!("queries/wallet_expire.sql", height.as_slice(), key)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn claim(
        &self,
        provider: ProviderAddress,
        setup: SetupId,
        funding: &Funding,
    ) -> Result<()> {
        let _serial = self.serial.lock().await;
        let wallet = self.wallet();
        let mut db = wallet.open(false).await?;
        let mut tx = db.begin().await?;
        let key = setup.as_bytes().as_slice();
        let duty = wallet.duty(&mut tx, provider, setup).await?;
        if duty.expired.is_some()
            || duty
                .pending
                .as_ref()
                .is_some_and(|signed| signed.offer().proposal.funding() != funding)
        {
            return Err(INVALID);
        }
        if let Some(id) = duty.reservation {
            let row = Row::get(&mut tx, &id).await?;
            if row.provider != provider.node.as_bytes()
                || funding.get(Side::A).as_slice() != [CoinId::from_bytes(fixed(&row.coin)?)]
            {
                return Err(INVALID);
            }
            if duty.pending.is_some() {
                row.transition(&mut tx, "Offered").await?;
            } else if !matches!(row.state.as_str(), "Offered" | "Closed") {
                return Err(INVALID);
            }
        }
        if duty.pending.is_none() {
            tx.rollback().await?;
            return Ok(());
        }
        query_file!("queries/wallet_attach.sql", key)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        #[cfg(feature = "integration-tests")]
        step("claim");
        Ok(())
    }
}

/// A test channel can be funded outside the local wallet.
#[cfg(any(test, feature = "integration-tests"))]
pub async fn seed_fixture_duty(
    chain: &ChainDir,
    principal: PrincipalId,
    delegate: Key,
    signed: &SignedPaidOffer,
) -> Result<()> {
    let wallet = Wallet::new(chain, principal, delegate);
    let provider = ProviderAddress::of(&signed.offer().provider).map_err(|_| INVALID)?;
    signed.check().map_err(|_| INVALID)?;
    let setup = checked(wallet, provider, signed)?;
    let mut db = wallet.open(true).await?;
    let mut tx = db.begin().await?;
    query_file!(
        "queries/wallet_stage.sql",
        setup.as_bytes().as_slice(),
        provider.node.as_bytes().as_slice(),
        provider.to_string(),
        None::<&[u8]>,
        None::<&[u8]>,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn stage(
    wallet: Wallet<'_>,
    provider: ProviderAddress,
    signed: &SignedPaidOffer,
) -> Result<()> {
    signed.check().map_err(|_| INVALID)?;
    let setup = checked(wallet, provider, signed)?;
    let key = setup.as_bytes().as_slice();
    let proposal = &signed.offer().proposal;
    let mut db = wallet.open(true).await?;
    let mut tx = db.begin().await?;
    let reservation = match proposal.funding().get(Side::A).as_slice() {
        [] => None,
        [coin] => {
            let row = Row::select(&mut tx, None, None, Some(*coin))
                .await?
                .ok_or(INVALID)?;
            if row.provider != provider.node.as_bytes() || row.state != "Pending" {
                return Err(INVALID);
            }
            let plan = row.plan(wallet)?;
            if plan.outputs().as_slice()[0].delegation()
                != proposal.parties().get(Side::A).payout_delegation()
            {
                return Err(INVALID);
            }
            row.signed(plan)?;
            Some(row.id)
        }
        _ => return Err(INVALID),
    };
    let id = reservation.as_deref();
    let pending = signed.encode().map_err(|_| INVALID)?;
    if let Some(prev) = DutyRow::lookup(&mut tx, setup).await? {
        if prev.address != provider.to_string()
            || prev.reservation_id.as_deref() != id
            || prev.pending.as_ref() != Some(&pending)
            || prev.expired.is_some()
        {
            return Err(INVALID);
        }
    } else {
        if let Some(id) = id {
            query_file!(
                "queries/wallet_detach.sql",
                id,
                provider.node.as_bytes().as_slice(),
                provider.to_string()
            )
            .execute(&mut *tx)
            .await?;
        }
        query_file!(
            "queries/wallet_stage.sql",
            key,
            provider.node.as_bytes().as_slice(),
            provider.to_string(),
            id,
            pending
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn mark_funded(
    chain: &ChainDir,
    principal: PrincipalId,
    delegate: Key,
    provider: ProviderAddress,
    setup: SetupId,
    channel: Digest,
    amount: u64,
) -> Result<()> {
    let wallet = Wallet::new(chain, principal, delegate);
    let mut db = wallet.open(false).await?;
    let mut tx = db.begin().await?;
    let key = setup.as_bytes().as_slice();
    let duty = wallet.duty(&mut tx, provider, setup).await?;
    if duty.pending.is_some() || duty.expired.is_some() {
        return Err(INVALID);
    }
    if let Some(id) = duty.reservation {
        let row = Row::get(&mut tx, &id).await?;
        if row.provider != provider.node.as_bytes()
            || row.amount()? != amount
            || !matches!(row.state.as_str(), "Offered" | "Closed")
        {
            return Err(INVALID);
        }
    }
    if let Some(old) = duty.channel {
        if old != channel {
            return Err(INVALID);
        }
        tx.rollback().await?;
        return Ok(());
    }
    query_file!(
        "queries/wallet_fund.sql",
        channel.as_bytes().as_slice(),
        key
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    #[cfg(feature = "integration-tests")]
    step("channel");
    Ok(())
}

/// Called only with a verified channel settlement. Its payout remains in the
/// channel store. A close releases coin claims, never the application budget.
pub(crate) async fn close_duty(
    chain: &ChainDir,
    principal: PrincipalId,
    delegate: Key,
    provider: ProviderAddress,
    setup: SetupId,
    floor: u64,
) -> Result<()> {
    let wallet = Wallet::new(chain, principal, delegate);
    let mut db = wallet.open(false).await?;
    let mut tx = db.begin().await?;
    let key = setup.as_bytes().as_slice();
    let duty = wallet.duty(&mut tx, provider, setup).await?;
    if duty.channel.is_none() {
        return Err(INVALID);
    }
    if duty.closed.is_some_and(|old| old >= floor) {
        tx.rollback().await?;
        return Ok(());
    }
    if let Some(id) = duty.reservation {
        let row = Row::get(&mut tx, &id).await?;
        row.transition(&mut tx, "Closed").await?;
    }
    let height = floor.to_be_bytes();
    query_file!("queries/wallet_close.sql", height.as_slice(), key)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    #[cfg(feature = "integration-tests")]
    step("discharge");
    Ok(())
}

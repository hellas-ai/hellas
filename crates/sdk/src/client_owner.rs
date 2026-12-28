//! Owner-approved channel funding, serialized across a requester's providers.
use crate::client_chain::recent_height;
use crate::coin_owner::{CoinOwnerError, OwnerReshape};
use hellas_auth::{
    Digest,
    authority::{AuthorityError, PrincipalId},
};
use hellas_authority::authenticator::{Authenticator, PublicKey, kernel_auth};
use hellas_chain::chain_dir::ChainDir;
use hellas_chain::{
    LightClient as _, QueryError,
    client::RemoteLightClient,
    domain::{ObjectKey, Transaction},
};
use hellas_channel::model::work::encode_kernel;
#[cfg(feature = "integration-tests")]
use hellas_channel::test_support::funding_step as step;
use hellas_kernel::{CoinDelegation, CoinId, Decode as _, Funding, Key, List, Reshape, Tx};
use hellas_private::StoreLocation;
use store::{INVALID, Row, Wallet, fixed};
mod duties;
mod store;
#[cfg(any(test, feature = "integration-tests"))]
#[doc(hidden)]
pub use duties::seed_fixture_duty;
pub(crate) use duties::{
    Duty, active_duties, close_duty, duties, duty, mark_funded, pending_delegation,
};
use std::{collections::BTreeSet, sync::Arc};

#[derive(Debug, thiserror::Error)]
pub enum ClientOwnerError {
    #[error(transparent)]
    Purchase(#[from] crate::transact::PurchaseError),
    #[error(transparent)]
    Approval(#[from] AuthorityError),
    #[error(transparent)]
    Plan(#[from] CoinOwnerError),
    #[error(transparent)]
    Chain(#[from] QueryError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Storage(#[from] hellas_channel::work_store::StorageError),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error("invalid client funding record: {0}")]
    Record(&'static str),
    #[error("client funding wallet is already open: {0}")]
    Locked(String),
    #[error("owner funding inputs changed; retry to approve a fresh exact split")]
    InputsSpent,
    #[error("funding terms expired before they were signed; retry to approve fresh terms")]
    TermsExpired,
}

/// The requester's passkey and funding metadata. It starts no authority or node.
/// Clones of its Arc share both the prompt lock and pending coin reservations.
pub struct ClientOwner {
    chain: hellas_chain::chain_dir::ChainDir,
    authenticator: Arc<dyn Authenticator>,
    public: PublicKey,
    principal: PrincipalId,
    owner: Key,
    delegate: Key,
    serial: tokio::sync::Mutex<()>,
    pub(crate) checked_providers: tokio::sync::Mutex<BTreeSet<hellas_client::ProviderAddress>>,
    _writer: std::fs::File,
}

pub(crate) struct TaggedDuty {
    pub duty: Duty,
    pub reservation: [u8; 16],
    pub amount: u64,
    pub coin: CoinId,
}

pub(crate) type FundingBinding<'a> = Box<
    dyn FnOnce(
            Option<[u8; 16]>,
        )
            -> futures::future::BoxFuture<'a, Result<(), crate::transact::PurchaseError>>
        + Send
        + 'a,
>;

/// Funding waits for its transaction to finalize; its caller bounds it.
pub(crate) struct FundingControls<'a, 'bind> {
    /// The clock that says whether a certified height is recent.
    pub context: Arc<commonware_runtime::tokio::Context>,
    /// The [`funding_cutoff`] of the quoted terms. Nothing is signed from there on.
    pub cutoff: u64,
    pub approval: Option<&'a dyn crate::paid_client::FundingApproval>,
    /// No fallback once approval, binding or signing can be in progress.
    pub committed: Option<&'a std::sync::atomic::AtomicBool>,
    /// A bound attempt may replay only the signed row it named before signing.
    pub replay: Option<[u8; 16]>,
    /// Runs after application reservation, before owner signing or replay submission.
    pub before_sign: Option<FundingBinding<'bind>>,
}

/// A retry may use an earlier, narrower grant. Only an already signed
/// transaction can be replayed after the caller has withdrawn authority.
fn check_delegation(
    requested: CoinDelegation,
    limit: CoinDelegation,
) -> Result<(), ClientOwnerError> {
    let permitted = match (requested, limit) {
        (CoinDelegation::Plain(_), _) => true,
        (CoinDelegation::Scoped(_, scope), CoinDelegation::Scoped(_, ceiling)) => {
            scope.max_deposit <= ceiling.max_deposit
                && scope.max_award <= ceiling.max_award
                && scope.remainder == ceiling.remainder
                && scope.max_job_price <= ceiling.max_job_price
                && scope.expiry <= ceiling.expiry
        }
        _ => false,
    };
    if requested.key() != limit.key() || !permitted {
        return Err(ClientOwnerError::Record(
            "pending delegation exceeds current funding authority",
        ));
    }
    Ok(())
}

/// Whether no deposit can open under `delegation` from `height` onwards.
fn expired(delegation: CoinDelegation, height: u64) -> bool {
    matches!(delegation, CoinDelegation::Scoped(_, scope) if scope.expiry.get() <= height)
}

/// The first height too late to sign a split for these terms. It confirms one
/// block later at the earliest, and a job started then must be paid before
/// the `horizon`.
pub(crate) fn funding_cutoff(
    timing: hellas_kernel::ChannelTiming,
    horizon: hellas_kernel::BlockHeight,
) -> u64 {
    use hellas_kernel::BlockHeight;
    timing
        .deadlines(BlockHeight::new(1), BlockHeight::new(u64::MAX))
        .map_or(0, |job| horizon.get().saturating_sub(job.payment.get()))
}

fn check_terms(
    delegation: CoinDelegation,
    cutoff: u64,
    height: u64,
) -> Result<(), ClientOwnerError> {
    if height >= cutoff || expired(delegation, height) {
        return Err(ClientOwnerError::TermsExpired);
    }
    Ok(())
}

impl ClientOwner {
    pub fn new(
        authenticator: Arc<dyn Authenticator>,
        delegate: Key,
        chain: &hellas_chain::chain_dir::ChainDir,
    ) -> Result<Self, ClientOwnerError> {
        let public = authenticator.public_key()?;
        let principal =
            PrincipalId::from_public_key(hellas_auth::PublicKey::P256(public.to_compressed()))?;
        let owner = Key::from_bytes(public.to_compressed());
        let root = Wallet {
            chain,
            principal,
            delegate,
        }
        .root();
        root.durability().create_dir_all(&root)?;
        let writer = hellas_private::open_lock_beside(&root.join("writer"))?;
        writer
            .try_lock()
            .map_err(|error| ClientOwnerError::Locked(error.to_string()))?;
        Ok(Self {
            chain: chain.clone(),
            authenticator,
            public,
            principal,
            owner,
            delegate,
            serial: tokio::sync::Mutex::new(()),
            checked_providers: Default::default(),
            _writer: writer,
        })
    }

    #[cfg(any(test, feature = "integration-tests", feature = "test-support"))]
    pub(crate) fn authenticator(&self) -> Arc<dyn Authenticator> {
        self.authenticator.clone()
    }

    pub const fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub const fn delegate(&self) -> Key {
        self.delegate
    }
    pub fn chain(&self) -> &hellas_chain::chain_dir::ChainDir {
        &self.chain
    }

    fn wallet(&self) -> Wallet<'_> {
        Wallet {
            chain: &self.chain,
            principal: self.principal,
            delegate: self.delegate,
        }
    }

    /// Follow only the reservation named by each setup. Unrelated providers
    /// and unclaimed splits need no signature checks.
    pub(crate) async fn tagged_duties(
        &self,
        duties: Vec<Duty>,
    ) -> Result<Vec<TaggedDuty>, ClientOwnerError> {
        let wallet = self.wallet();
        let mut tagged = Vec::new();
        if duties.is_empty() {
            return Ok(tagged);
        }
        let mut db = wallet.read().await?.ok_or(INVALID)?;
        for duty in duties {
            let Some(id) = &duty.reservation else {
                continue;
            };
            let row = Row::get(&mut db, id).await?;
            let Some(app) = &row.app else { continue };
            if row.provider != duty.provider.node.as_bytes()
                || !matches!(row.state.as_str(), "Offered" | "Closed")
            {
                return Err(INVALID);
            }
            if row.signed.is_some() {
                row.signed(row.plan(wallet)?)?;
            }
            tagged.push(TaggedDuty {
                duty,
                reservation: fixed(app)?,
                coin: CoinId::from_bytes(fixed(&row.coin)?),
                amount: row.amount()?,
            });
        }
        Ok(tagged)
    }

    /// Check a bound attempt before asking for a quote. Funding repeats the
    /// identity check under the prompt lock after any intervening network work.
    pub(crate) async fn check_replay(
        &self,
        provider: iroh::EndpointId,
        id: [u8; 16],
        approval: Option<&dyn crate::paid_client::FundingApproval>,
    ) -> Result<(), ClientOwnerError> {
        let wallet = self.wallet();
        let mut db = wallet.inspect().await?.ok_or(INVALID)?;
        let row = match Row::get(&mut db, &id).await {
            // Expiry released the split before it was signed.
            Err(ClientOwnerError::Sqlx(sqlx::Error::RowNotFound)) => {
                return Err(ClientOwnerError::Record("funding reservation mismatch"));
            }
            row => row?,
        };
        let app = approval.map(|gate| gate.reservation(self.chain.network(), provider));
        row.check_pending(provider, app, Some(id))?;
        row.signed(row.plan(wallet)?)?;
        Ok(())
    }

    /// Free the coins of every split, with any provider, whose delegation
    /// expired by the certified `height` before the owner signed it. Nothing
    /// was submitted, and the caller's prompt lock excludes an approval in
    /// progress. A signed split may still finalize, so only [`Self::expire`]
    /// ends its offer.
    async fn release_expired(&self, height: u64) -> Result<(), ClientOwnerError> {
        let wallet = self.wallet();
        let Some(mut db) = wallet.read().await? else {
            return Ok(());
        };
        let mut released = Vec::new();
        for row in sqlx::query_file!("queries/wallet_unsigned.sql")
            .fetch_all(&mut db)
            .await?
        {
            let delegation = CoinDelegation::decode_exact(&row.delegation).map_err(|_| INVALID)?;
            if expired(delegation, height) {
                released.push(row.id);
            }
        }
        drop(db);
        if released.is_empty() {
            return Ok(());
        }
        let mut db = wallet.open(false).await?;
        let mut tx = db.begin().await?;
        for id in released {
            sqlx::query_file!("queries/wallet_deny.sql", id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Recovery by explicit approval ID is never permission to sign another split.
    pub(crate) fn recover_funding_intent<'a>(
        &'a self,
        chain: &'a RemoteLightClient,
        provider: iroh::EndpointId,
        reservation: [u8; 16],
        controls: FundingControls<'a, 'a>,
    ) -> impl Future<Output = Result<Funding, ClientOwnerError>> + 'a {
        Box::pin(async move {
            let _serial = self.serial.lock().await;
            let wallet = self.wallet();
            let mut db = wallet.read().await?.ok_or(INVALID)?;
            let row = Row::select(&mut db, None, Some(reservation), None)
                .await?
                .ok_or(INVALID)?;
            drop(db);
            if row.provider != provider.as_bytes() || row.state != "Pending" || row.signed.is_none()
            {
                return Err(INVALID);
            }
            let plan = row.plan(wallet)?;
            self.submit(chain, row, plan, controls).await
        })
    }

    async fn submit(
        &self,
        chain: &RemoteLightClient,
        row: Row,
        plan: OwnerReshape,
        controls: FundingControls<'_, '_>,
    ) -> Result<Funding, ClientOwnerError> {
        let wallet = self.wallet();
        let floor = plan.floor().ok_or(INVALID)?;
        let retained = row
            .signed
            .as_ref()
            .map(|_| row.signed(plan.clone()))
            .transpose()?;
        if let Some(committed) = controls.committed {
            committed.store(true, std::sync::atomic::Ordering::Release);
        }
        if let Some(gate) = controls.approval {
            let app = fixed(row.app.as_deref().ok_or(INVALID)?)?;
            let provider =
                iroh::EndpointId::from_bytes(&fixed(&row.provider)?).map_err(|_| INVALID)?;
            if gate.reservation(self.chain.network(), provider) != app {
                return Err(INVALID);
            }
            if row.approved.is_some() {
                gate.recover(app, row.amount()?)
                    .await
                    .map_err(|_| ClientOwnerError::Record("funding approval recovery denied"))?;
            } else {
                if gate.reserve(app, row.amount()?).await.is_err() {
                    let mut db = wallet.open(false).await?;
                    let mut tx = db.begin().await?;
                    sqlx::query_file!("queries/wallet_deny.sql", row.id)
                        .execute(&mut *tx)
                        .await?;
                    tx.commit().await?;
                    return Err(ClientOwnerError::Record("application funding denied"));
                }
                #[cfg(feature = "integration-tests")]
                step("approval");
            }
        } else if row.app.is_some() && row.signed.is_none() {
            return Err(ClientOwnerError::Record("missing funding approval"));
        }
        if row.approved.is_none() {
            let mut db = wallet.open(false).await?;
            row.approve(&mut db).await?;
            #[cfg(feature = "integration-tests")]
            step("reservation");
        }
        if let Some(bind) = controls.before_sign {
            bind(Some(fixed(&row.id)?)).await?;
            #[cfg(feature = "integration-tests")]
            step("binding");
        }
        let reshape = if let Some(retained) = retained {
            retained
        } else {
            let delegation = row.delegation()?;
            let (context, cutoff) = (controls.context, controls.cutoff);
            let assertion = self
                .authenticator
                .assert(Digest::from(*plan.payload_hash().as_bytes()))
                .await?;
            let Tx::Owner(reshape) = plan.authorize(kernel_auth(&self.public, &assertion)?)? else {
                return Err(INVALID);
            };
            // The prompt may outlast the terms. A signature then would pin the
            // coins to a split no provider accepts.
            let height = recent_height(chain, &context, floor.0).await?;
            check_terms(delegation, cutoff, height)?;
            let mut db = wallet.open(false).await?;
            let mut tx = db.begin().await?;
            if sqlx::query_file!("queries/wallet_sign.sql", encode_kernel(&reshape), row.id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                != 1
            {
                tx.rollback().await?;
                return Err(INVALID);
            }
            tx.commit().await?;
            #[cfg(feature = "integration-tests")]
            step("signing");
            reshape
        };
        let result = self.finish(chain, &reshape, floor).await;
        if row.state == "Pending" && matches!(result, Err(ClientOwnerError::InputsSpent)) {
            let mut db = wallet.open(false).await?;
            let mut tx = db.begin().await?;
            row.transition(&mut tx, "Conflicted").await?;
            tx.commit().await?;
        }
        result
    }
    #[cfg(feature = "integration-tests")]
    #[doc(hidden)]
    pub async fn fund(
        &self,
        chain: &RemoteLightClient,
        provider: iroh::EndpointId,
        need: u64,
    ) -> Result<Funding, ClientOwnerError> {
        self.fund_with_approval(
            chain,
            provider,
            need,
            FundingControls {
                context: Arc::new(hellas_channel::test_support::context()),
                cutoff: u64::MAX,
                approval: None,
                replay: None,
                committed: None,
                before_sign: None,
            },
        )
        .await
    }

    #[cfg(feature = "integration-tests")]
    pub(crate) fn fund_with_approval<'a>(
        &'a self,
        chain: &'a RemoteLightClient,
        provider: iroh::EndpointId,
        need: u64,
        controls: FundingControls<'a, 'a>,
    ) -> impl Future<Output = Result<Funding, ClientOwnerError>> + 'a {
        let plain = CoinDelegation::Plain(self.delegate);
        self.fund_scoped(chain, provider, need, plain, plain, controls)
    }

    pub(crate) async fn fund_scoped(
        &self,
        chain: &RemoteLightClient,
        provider: iroh::EndpointId,
        need: u64,
        delegation: CoinDelegation,
        limit: CoinDelegation,
        controls: FundingControls<'_, '_>,
    ) -> Result<Funding, ClientOwnerError> {
        if need == 0 && delegation == CoinDelegation::None && controls.replay.is_none() {
            let empty = List::empty(CoinId::from_bytes([0; CoinId::LENGTH]));
            return Ok(Funding::new(empty.clone(), empty));
        }
        if delegation.key() != Some(self.delegate) {
            return Err(ClientOwnerError::Record("funding delegation"));
        }
        let network = self.chain.network();
        let _serial = self.serial.lock().await;
        let wallet = self.wallet();
        let app = controls
            .approval
            .map(|gate| gate.reservation(network, provider));
        // The quote's height may predate its observers and the wait for the
        // lock. Only a first signature depends on it.
        let signed = controls.replay.is_some()
            || match wallet.read().await? {
                Some(mut db) => Row::select(&mut db, Some(provider), app, None)
                    .await?
                    .is_some_and(|row| row.signed.is_some()),
                None => false,
            };
        if !signed {
            let height = recent_height(chain, &controls.context, 0).await?;
            Box::pin(self.release_expired(height)).await?;
            check_terms(delegation, controls.cutoff, height)?;
        }
        let existing = if controls.replay.is_some() {
            wallet.inspect().await?
        } else {
            wallet.read().await?
        };
        let reserved = if let Some(mut db) = existing {
            if let Some(row) = Row::select(&mut db, Some(provider), app, None).await? {
                drop(db);
                row.check_pending(provider, app, controls.replay)?;
                let plan = row.plan(wallet)?;
                if row.amount()? != need || row.delegation()? != delegation {
                    return Err(ClientOwnerError::Record(
                        "pending funding differs from quote",
                    ));
                }
                if row.signed.is_none() {
                    check_delegation(delegation, limit)?;
                }
                return self.submit(chain, row, plan, controls).await;
            }
            store::claims(&mut db).await?
        } else {
            BTreeSet::new()
        };
        if controls.replay.is_some() {
            return Err(ClientOwnerError::Record(
                "missing signed funding reservation",
            ));
        }
        check_delegation(delegation, limit)?;
        let plan = {
            let mut blocks = chain.finalized_blocks().await?;
            loop {
                match blocks
                    .read(|| {
                        OwnerReshape::split_avoiding(
                            chain, network, self.owner, need, delegation, &reserved,
                        )
                    })
                    .await
                {
                    Err(CoinOwnerError::NoSnapshot) => blocks.next().await?,
                    Err(CoinOwnerError::Query(error))
                        if crate::client_chain::waiting_for_state(&error) =>
                    {
                        blocks.next().await?;
                    }
                    result => break result?,
                }
            }
        };
        // Planning may have waited for blocks. Reserve and prompt for nothing stale.
        check_terms(delegation, controls.cutoff, plan.floor().ok_or(INVALID)?.0)?;
        let row = Row::new(provider, app, &plan)?;
        {
            let mut db = wallet.open(true).await?;
            let mut tx = db.begin().await?;
            row.insert(&mut tx).await?;
            tx.commit().await?;
        }
        self.submit(chain, row, plan, controls).await
    }
    async fn finish(
        &self,
        chain: &RemoteLightClient,
        reshape: &Reshape,
        floor: (u64, [u8; 32]),
    ) -> Result<Funding, ClientOwnerError> {
        let network = self.chain.network();
        let coin = Reshape::output_ids(network, reshape.inputs(), reshape.outputs()).as_slice()[0];
        let mut submitted = false;
        let mut blocks = chain.finalized_blocks().await?;
        loop {
            let snapshot = crate::client_chain::read_applied(&mut blocks, || {
                let keys = std::iter::once(coin)
                    .chain(reshape.inputs().iter().copied())
                    .map(ObjectKey::Coin)
                    .collect();
                chain.get_objects(keys)
            })
            .await?;
            if snapshot.network != network {
                return Err(CoinOwnerError::Network.into());
            }
            if snapshot.block.height < floor.0 {
                blocks.next().await?;
                continue;
            }
            if snapshot.block.height == floor.0 && snapshot.block.payload != floor.1.into() {
                return Err(ClientOwnerError::Record(
                    "planning root differs at its finalized height",
                ));
            }
            let output = snapshot.coin(coin)?;
            if let Some(actual) = output {
                let expected = reshape.outputs().as_slice()[0];
                if actual.owner != self.owner.into()
                    || actual.delegation != expected.delegation()
                    || actual.value != expected.value()
                {
                    return Err(ClientOwnerError::Record("finalized funding output"));
                }
            } else {
                let mut value = 0_u64;
                for input in reshape.inputs().iter() {
                    let live = snapshot
                        .coin(*input)?
                        .ok_or(ClientOwnerError::InputsSpent)?;
                    if live.owner != self.owner.into()
                        || live
                            .delegate()
                            .is_some_and(|key| key != self.delegate.into())
                    {
                        return Err(INVALID);
                    }
                    value = value.checked_add(live.value).ok_or(INVALID)?;
                }
                if reshape
                    .outputs()
                    .iter()
                    .try_fold(0_u64, |total, payout| total.checked_add(payout.value()))
                    != Some(value)
                {
                    return Err(INVALID);
                }
            }
            if output.is_some() {
                #[cfg(feature = "integration-tests")]
                step("confirmation");
                return Ok(one_coin(coin));
            }
            if !submitted {
                let outcome = chain
                    .submit_tx(Transaction::Kernel(Tx::Owner(reshape.clone())))
                    .await?;
                if !matches!(
                    outcome,
                    hellas_rpc::SubmitTxOutcome::Enqueued | hellas_rpc::SubmitTxOutcome::Duplicate
                ) {
                    return Err(ClientOwnerError::Record("owner reshape was refused"));
                }
                #[cfg(feature = "integration-tests")]
                step("submission");
                submitted = true;
            }
            blocks.next().await?;
        }
    }
}

fn one_coin(coin: CoinId) -> Funding {
    Funding::new(
        List::take([coin; hellas_kernel::MAX_PARTY_INPUTS], 1),
        List::empty(CoinId::from_bytes([0; CoinId::LENGTH])),
    )
}

#[cfg(all(test, feature = "integration-tests"))]
mod tests;

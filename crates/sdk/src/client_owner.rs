//! Owner-approved channel funding, serialized across a requester's providers.
use crate::{
    coin_owner::{CoinOwnerError, OwnerReshape},
    work_config::WorkConfig,
};
use hellas_auth::{
    Digest,
    authority::{AuthorityError, PrincipalId},
};
use hellas_authority::authenticator::{Authenticator, PublicKey, kernel_auth};
use hellas_chain::{
    LightClient as _, QueryError,
    client::RemoteLightClient,
    domain::{ObjectKey, Transaction},
};
use hellas_channel::work_store::{FundingSplit, Wallet, WorkStoreError};
use hellas_kernel::{CoinDelegation, CoinId, Funding, Key, List, NetworkId, Reshape, Side, Tx};
use hellas_wire::peers::PeerId;
use std::sync::Arc;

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
    Store(#[from] WorkStoreError),
    #[error("channel funding refused: {0}")]
    Refused(&'static str),
    #[error("owner funding inputs changed; retry to approve a fresh exact split")]
    InputsSpent,
}

/// The requester's passkey and what it signed to fund channels. It starts no
/// authority or node. Clones of its Arc share the prompt lock.
pub struct ClientOwner {
    network: NetworkId,
    authenticator: Arc<dyn Authenticator>,
    public: PublicKey,
    principal: PrincipalId,
    owner: Key,
    delegate: Key,
    wallet: Wallet,
    serial: tokio::sync::Mutex<()>,
}

pub(crate) type FundingBinding<'a> =
    Box<dyn FnOnce() -> Result<(), crate::transact::PurchaseError> + Send + 'a>;

/// Funding waits for its transaction to finalize; its caller bounds it.
pub(crate) struct FundingControls<'a> {
    pub approval: Option<&'a dyn crate::paid_client::FundingApproval>,
    /// Runs after application reservation, before owner signing or replay submission.
    pub before_sign: Option<FundingBinding<'a>>,
}

impl ClientOwner {
    pub fn new(
        authenticator: Arc<dyn Authenticator>,
        delegate: Key,
        config: &WorkConfig,
    ) -> Result<Self, ClientOwnerError> {
        let public = authenticator.public_key()?;
        let principal =
            PrincipalId::from_public_key(hellas_auth::PublicKey::P256(public.to_compressed()))?;
        let owner = Key::from_bytes(public.to_compressed());
        Ok(Self {
            network: config.network(),
            authenticator,
            public,
            principal,
            owner,
            delegate,
            wallet: config.setups(Side::A).wallet(owner, delegate)?,
            serial: tokio::sync::Mutex::new(()),
        })
    }

    pub const fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub const fn delegate(&self) -> Key {
        self.delegate
    }
    pub(crate) const fn owner(&self) -> Key {
        self.owner
    }
    /// Whether the coins split off here are for the channels of `config`.
    pub(crate) fn funds(&self, config: &WorkConfig) -> bool {
        *self.wallet.setups() == config.setups(Side::A)
    }

    #[cfg(all(test, feature = "integration-tests"))]
    pub(crate) async fn fund(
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
                approval: None,
                before_sign: None,
            },
        )
        .await
    }

    #[cfg(all(test, feature = "integration-tests"))]
    pub(crate) fn fund_with_approval<'a>(
        &'a self,
        chain: &'a RemoteLightClient,
        provider: iroh::EndpointId,
        need: u64,
        controls: FundingControls<'a>,
    ) -> impl Future<Output = Result<Funding, ClientOwnerError>> + 'a {
        self.fund_scoped(
            chain,
            provider,
            need,
            CoinDelegation::Plain(self.delegate),
            controls,
        )
    }

    /// Splits off one coin worth `need` for a channel with `provider`, or
    /// takes up the split already signed for one.
    pub(crate) async fn fund_scoped(
        &self,
        chain: &RemoteLightClient,
        provider: iroh::EndpointId,
        need: u64,
        delegation: CoinDelegation,
        controls: FundingControls<'_>,
    ) -> Result<Funding, ClientOwnerError> {
        if need == 0 && delegation == CoinDelegation::None {
            let empty = List::empty(CoinId::from_bytes([0; CoinId::LENGTH]));
            return Ok(Funding::new(empty.clone(), empty));
        }
        if delegation.key() != Some(self.delegate) {
            return Err(ClientOwnerError::Refused(
                "the quote delegates to another key",
            ));
        }
        let network = self.network;
        let peer = PeerId::from_bytes(*provider.as_bytes());
        let FundingControls {
            approval,
            mut before_sign,
        } = controls;
        let _serial = self.serial.lock().await;
        if let Some(signed) = self.wallet.waiting(peer).await? {
            let output = signed.split.outputs().as_slice()[0];
            // An application takes up only an amount it approved itself.
            let wanted = output.value() == need
                && output.delegation() == delegation
                && (approval.is_none() || signed.reservation.is_some());
            if wanted {
                if let Some((gate, reservation)) = approval.zip(signed.reservation) {
                    gate.recover(reservation, need).await.map_err(|_| {
                        ClientOwnerError::Refused("the application did not recover its approval")
                    })?;
                }
                if let Some(bind) = before_sign.take() {
                    bind()?;
                }
            }
            // The split of an earlier quote is finished too: it can still
            // land, and then its coin is there to be split again.
            if self.finish(chain, &signed, wanted).await? {
                return Ok(one_coin(signed.coin));
            }
            if wanted {
                return Err(ClientOwnerError::InputsSpent);
            }
        }
        let approval = approval.map(|gate| (gate, gate.reservation(network, provider)));
        if let Some((_, reservation)) = approval
            && self.wallet.is_reserved(reservation).await?
        {
            return Err(ClientOwnerError::Refused(
                "the application's reservation was used before",
            ));
        }
        let (held, oldest) = self.wallet.held().await?;
        let plan = {
            let mut blocks = chain.finalized_blocks().await?;
            loop {
                match blocks
                    .read(|| {
                        OwnerReshape::split_avoiding(
                            chain, network, self.owner, need, delegation, &held, oldest,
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
        let seen = plan.planned();
        if let Some((gate, reservation)) = approval {
            gate.reserve(reservation, need)
                .await
                .map_err(|_| ClientOwnerError::Refused("the application denied the amount"))?;
        }
        if let Some(bind) = before_sign.take() {
            bind()?;
        }
        let assertion = self
            .authenticator
            .assert(Digest::from(*plan.payload_hash().as_bytes()))
            .await?;
        let Tx::Owner(split) = plan.authorize(kernel_auth(&self.public, &assertion)?)? else {
            return Err(CoinOwnerError::Split.into());
        };
        let signed = FundingSplit {
            coin: Reshape::output_ids(network, split.inputs(), split.outputs()).as_slice()[0],
            reservation: approval.map(|(_, reservation)| reservation),
            split,
            seen,
        };
        self.wallet.save(peer, &signed).await?;
        if !self.finish(chain, &signed, true).await? {
            return Err(ClientOwnerError::InputsSpent);
        }
        Ok(one_coin(signed.coin))
    }

    /// Sends the split until a block shows that it landed, or that it cannot, and
    /// records that block. Returns whether its coin is there for a channel, if
    /// one wants it.
    async fn finish(
        &self,
        chain: &RemoteLightClient,
        signed: &FundingSplit,
        wanted: bool,
    ) -> Result<bool, ClientOwnerError> {
        let FundingSplit {
            coin,
            split,
            seen: (height, payload),
            ..
        } = signed;
        let mut submitted = false;
        let mut blocks = chain.finalized_blocks().await?;
        let (seen, landed) = 'blocks: loop {
            let snapshot = crate::client_chain::read_applied(&mut blocks, || {
                let keys = std::iter::once(coin)
                    .chain(split.inputs())
                    .copied()
                    .map(ObjectKey::Coin)
                    .collect();
                chain.get_objects(keys)
            })
            .await?;
            if snapshot.network != self.network {
                return Err(CoinOwnerError::Network.into());
            }
            if snapshot.block.height < *height {
                blocks.next().await?;
                continue;
            }
            if snapshot.block.height == *height && snapshot.block.payload != (*payload).into() {
                return Err(ClientOwnerError::Refused(
                    "planning root differs at its finalized height",
                ));
            }
            let seen = (snapshot.block.height, snapshot.block.payload.into());
            if let Some(found) = snapshot.coin(*coin)? {
                // Another split of the same inputs gives its first coin this id.
                let output = split.outputs().as_slice()[0];
                let ours = found.value == output.value() && found.delegation == output.delegation();
                break (seen, ours);
            }
            for input in split.inputs() {
                if snapshot.coin(*input)?.is_none() {
                    break 'blocks (seen, false);
                }
            }
            if !submitted {
                let outcome = chain
                    .submit_tx(Transaction::Kernel(Tx::Owner(split.clone())))
                    .await?;
                if !matches!(
                    outcome,
                    hellas_rpc::SubmitTxOutcome::Enqueued | hellas_rpc::SubmitTxOutcome::Duplicate
                ) {
                    return Err(ClientOwnerError::Refused("the chain refused the split"));
                }
                submitted = true;
            }
            blocks.next().await?;
        };
        let usable = landed && wanted;
        self.wallet.checked(*coin, seen, !usable).await?;
        Ok(usable)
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

//! Owner-approved channel funding, serialized across a requester's providers.
use crate::coin_owner::{CoinOwnerError, OwnerReshape};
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
use hellas_kernel::{
    CoinId, Decode as _, Encode as _, Funding, Key, List, NetworkId, Reshape, Secp256k1Verifier,
    SigVerifier, Tx,
};
use hellas_private::StoreLocation;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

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
    Json(#[from] serde_json::Error),
    #[error("invalid client funding record: {0}")]
    Record(&'static str),
    #[error("client funding wallet is already open: {0}")]
    Locked(String),
    #[error("owner funding timed out after {0:?}")]
    Timeout(Duration),
    #[error("owner funding inputs changed; retry to approve a fresh exact split")]
    InputsSpent,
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
    root: StoreLocation,
    serial: tokio::sync::Mutex<()>,
    _writer: std::fs::File,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum FundingState {
    Pending,
    Offered,
    Conflicted,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    network: String,
    provider: String,
    need: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reservation: Option<[u8; 16]>,
    reshape: String,
    state: FundingState,
    floor_height: u64,
    floor_payload: [u8; 32],
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SettledFunding {
    reservation: [u8; 16],
    provider: iroh::EndpointId,
    coin: [u8; 32],
    amount: u64,
}

/// Signed funding intents not yet retired by a verified close. Signing a new
/// one is refused at this many; recovering existing ones is not.
const MAX_LIVE_FUNDING_INTENTS: usize = 4096;

#[derive(PartialEq, Eq)]
pub(crate) struct FundingIntent {
    pub reservation: [u8; 16],
    pub network: NetworkId,
    pub provider: iroh::EndpointId,
    pub amount: u64,
    pub funding: Funding,
    pub settled: bool,
}

pub(crate) type FundingBinding<'a> =
    Box<dyn FnOnce() -> Result<(), crate::transact::PurchaseError> + Send + 'a>;

pub(crate) struct FundingControls<'a> {
    pub deadline: crate::client_chain::Deadline,
    pub approval: Option<&'a dyn crate::paid_client::FundingApproval>,
    /// Runs after application reservation, before owner signing or replay submission.
    pub before_sign: Option<FundingBinding<'a>>,
}

impl ClientOwner {
    pub(crate) fn recover_funding_intent<'a>(
        &'a self,
        chain: &'a RemoteLightClient,
        provider: iroh::EndpointId,
        reservation: [u8; 16],
        controls: FundingControls<'a>,
    ) -> impl Future<Output = Result<Funding, ClientOwnerError>> + 'a {
        Box::pin(self.recover_funding_intent_inner(chain, provider, reservation, controls))
    }

    async fn recover_funding_intent_inner(
        &self,
        chain: &RemoteLightClient,
        provider: iroh::EndpointId,
        reservation: [u8; 16],
        controls: FundingControls<'_>,
    ) -> Result<Funding, ClientOwnerError> {
        let network = self.chain.network();
        let FundingControls {
            deadline,
            approval,
            mut before_sign,
        } = controls;
        tokio::time::timeout_at(deadline.at(), async {
            let _serial = self.serial.lock().await;
            let path = self.unsettled_intent(reservation)?;
            let bytes = hellas_private::read_bounded_regular_file(
                &path,
                Reshape::MAX_ENCODED_SIZE * 2 + 1024,
            )?;
            let record: Record = serde_json::from_slice(&bytes)?;
            let (record_network, record_provider, reshape) = self.decode(&record)?;
            if record_network != network
                || record_provider != provider
                || record.reservation != Some(reservation)
            {
                return Err(ClientOwnerError::Record("funding archive identity"));
            }
            if let Some(gate) = approval {
                if gate.reservation(network, provider) != reservation {
                    return Err(ClientOwnerError::Record("funding reservation mismatch"));
                }
                gate.recover(reservation, record.need)
                    .await
                    .map_err(|_| ClientOwnerError::Record("funding approval recovery denied"))?;
            }
            if let Some(bind) = before_sign.take() {
                bind()?;
            }
            self.finish(
                chain,
                network,
                &reshape,
                (record.floor_height, record.floor_payload),
            )
            .await
        })
        .await
        .map_err(|_| ClientOwnerError::Timeout(deadline.budget()))?
    }

    pub(crate) async fn live_funding_intents(
        &self,
    ) -> Result<Vec<FundingIntent>, ClientOwnerError> {
        let _serial = self.serial.lock().await;
        Ok(self.read_live_intents()?.into_values().collect())
    }

    fn read_live_intents(
        &self,
    ) -> Result<std::collections::BTreeMap<[u8; 16], FundingIntent>, ClientOwnerError> {
        let mut intents = std::collections::BTreeMap::new();
        for path in self.intent_files("funding-intents")? {
            let path = path?;
            let bytes = hellas_private::read_bounded_regular_file(
                &path,
                Reshape::MAX_ENCODED_SIZE * 2 + 1024,
            )?;
            let record: Record = serde_json::from_slice(&bytes)?;
            let (network, provider, reshape) = self.decode(&record)?;
            let reservation = record
                .reservation
                .ok_or(ClientOwnerError::Record("untagged funding archive"))?;
            if path != self.reservation_path("funding-intents", reservation) {
                return Err(ClientOwnerError::Record("funding archive identity"));
            }
            intents.insert(
                reservation,
                FundingIntent {
                    reservation,
                    network,
                    provider,
                    amount: record.need,
                    funding: one_coin(
                        Reshape::output_ids(network, reshape.inputs(), reshape.outputs())
                            .as_slice()[0],
                    ),
                    settled: false,
                },
            );
        }
        Ok(intents)
    }

    pub(crate) async fn funding_intents(&self) -> Result<Vec<FundingIntent>, ClientOwnerError> {
        let _serial = self.serial.lock().await;
        let mut intents = self.read_live_intents()?;
        for path in self.intent_files("settled-funding")? {
            let path = path?;
            let record: SettledFunding =
                serde_json::from_slice(&hellas_private::read_bounded_regular_file(&path, 1024)?)?;
            if path != self.reservation_path("settled-funding", record.reservation) {
                return Err(ClientOwnerError::Record("settled funding identity"));
            }
            let mut intent = FundingIntent {
                reservation: record.reservation,
                network: self.chain.network(),
                provider: record.provider,
                amount: record.amount,
                funding: one_coin(CoinId::from_bytes(record.coin)),
                settled: false,
            };
            if let Some(live) = intents.get(&intent.reservation) {
                if live != &intent {
                    return Err(ClientOwnerError::Record(
                        "settled funding differs from intent",
                    ));
                }
                // An interrupted retirement still has its signed intent. Verify
                // the channel before finishing the unlink.
                continue;
            }
            intent.settled = true;
            intents.insert(intent.reservation, intent);
        }
        Ok(intents.into_values().collect())
    }

    fn unsettled_intent(&self, reservation: [u8; 16]) -> Result<PathBuf, ClientOwnerError> {
        if self
            .reservation_path("settled-funding", reservation)
            .try_exists()?
        {
            return Err(ClientOwnerError::Record(
                "funding reservation is already consumed",
            ));
        }
        Ok(self.reservation_path("funding-intents", reservation))
    }

    fn reservation_path(&self, directory: &str, reservation: [u8; 16]) -> PathBuf {
        self.root
            .join(directory)
            .join(format!("{}.json", hex::encode(reservation)))
    }

    fn intent_files(
        &self,
        directory: &str,
    ) -> Result<impl Iterator<Item = std::io::Result<PathBuf>>, ClientOwnerError> {
        let dir = match std::fs::read_dir(self.root.join(directory)) {
            Ok(dir) => Some(dir),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        Ok(dir.into_iter().flatten().filter_map(|entry| match entry {
            Ok(entry) => {
                let path = entry.path();
                path.extension()
                    .is_some_and(|ext| ext == "json")
                    .then_some(Ok(path))
            }
            Err(error) => Some(Err(error)),
        }))
    }

    fn funding_at_limit(&self) -> Result<bool, ClientOwnerError> {
        for (index, file) in self.intent_files("funding-intents")?.enumerate() {
            file?;
            if index + 1 == MAX_LIVE_FUNDING_INTENTS {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn remove_signed_intent(&self, reservation: [u8; 16]) -> Result<(), ClientOwnerError> {
        match std::fs::remove_file(self.reservation_path("funding-intents", reservation)) {
            Ok(()) => self
                .root
                .durability()
                .sync_directory(&self.root.join("funding-intents"))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub(crate) async fn retire_funding(
        &self,
        intent: &FundingIntent,
    ) -> Result<(), ClientOwnerError> {
        let _serial = self.serial.lock().await;
        let record = SettledFunding {
            reservation: intent.reservation,
            provider: intent.provider,
            amount: intent.amount,
            coin: intent.funding.get(hellas_kernel::Side::A).as_slice()[0].to_bytes(),
        };
        let active = self.path(intent.provider);
        let remove_active = match self.read_record(&active)? {
            Some(active) if active.reservation == Some(intent.reservation) => {
                let (network, provider, reshape) = self.decode(&active)?;
                let coin =
                    Reshape::output_ids(network, reshape.inputs(), reshape.outputs()).as_slice()[0];
                if provider != intent.provider || coin.to_bytes() != record.coin {
                    return Err(ClientOwnerError::Record(
                        "active funding differs from intent",
                    ));
                }
                true
            }
            _ => false,
        };
        let durability = self.root.durability();
        durability.create_dir_all(&self.root.join("settled-funding"))?;
        // Publish the association first. Recovery can finish either unlink after a crash.
        let receipt = self.reservation_path("settled-funding", intent.reservation);
        if receipt.try_exists()? {
            let previous: SettledFunding = serde_json::from_slice(
                &hellas_private::read_bounded_regular_file(&receipt, 1024)?,
            )?;
            if previous != record {
                return Err(ClientOwnerError::Record(
                    "settled funding differs from intent",
                ));
            }
        } else {
            durability.write_atomically(&receipt, ".pending", &serde_json::to_vec(&record)?)?;
        }
        if remove_active {
            std::fs::remove_file(active)?;
            durability.sync_directory(&self.root)?;
        }
        self.remove_signed_intent(intent.reservation)
    }

    pub fn new(
        authenticator: Arc<dyn Authenticator>,
        delegate: Key,
        chain: &hellas_chain::chain_dir::ChainDir,
    ) -> Result<Self, ClientOwnerError> {
        let public = authenticator.public_key()?;
        let principal =
            PrincipalId::from_public_key(hellas_auth::PublicKey::P256(public.to_compressed()))?;
        let owner = Key::from_bytes(public.to_compressed());
        let root = chain.client().child("owners").child(format!(
            "{}-{}",
            hex::encode(owner.to_bytes()),
            hex::encode(delegate.to_bytes())
        ));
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
            root,
            serial: tokio::sync::Mutex::new(()),
            _writer: writer,
        })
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

    fn path(&self, provider: iroh::EndpointId) -> PathBuf {
        self.root
            .join(format!("{}.json", hex::encode(provider.as_bytes())))
    }

    fn decode(
        &self,
        record: &Record,
    ) -> Result<(NetworkId, iroh::EndpointId, Reshape), ClientOwnerError> {
        let network = NetworkId::new(&record.network).ok_or(ClientOwnerError::Record("network"))?;
        if network != self.chain.network() {
            return Err(ClientOwnerError::Record(
                "funding network differs from selected chain",
            ));
        }
        let provider = record
            .provider
            .parse()
            .map_err(|_| ClientOwnerError::Record("provider"))?;
        let bytes = hex::decode(&record.reshape)
            .map_err(|_| ClientOwnerError::Record("reshape encoding"))?;
        let reshape =
            Reshape::decode_exact(&bytes).map_err(|_| ClientOwnerError::Record("reshape"))?;
        let outputs = reshape.outputs().as_slice();
        if record.need == 0
            || reshape.inputs().is_empty()
            || !(1..=2).contains(&outputs.len())
            || outputs[0].owner() != self.owner
            || outputs[0].delegate() != Some(self.delegate)
            || outputs[0].value() != record.need
            || outputs.get(1).is_some_and(|change| {
                change.owner() != self.owner || change.delegate().is_some() || change.value() == 0
            })
            || !Secp256k1Verifier::new().verify_auth(
                reshape.auth(),
                self.owner,
                Reshape::payload_hash(network, reshape.inputs(), reshape.outputs()),
            )
        {
            return Err(ClientOwnerError::Record("owner authorization or outputs"));
        }
        Ok((network, provider, reshape))
    }

    fn records(&self) -> Result<Vec<(PathBuf, Record, Reshape)>, ClientOwnerError> {
        let mut records = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let path = entry?.path();
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            let bytes = hellas_private::read_bounded_regular_file(
                &path,
                Reshape::MAX_ENCODED_SIZE * 2 + 1024,
            )?;
            let record: Record = serde_json::from_slice(&bytes)?;
            let (_, provider, reshape) = self.decode(&record)?;
            if path != self.path(provider) {
                return Err(ClientOwnerError::Record("file binding"));
            }
            records.push((path, record, reshape));
        }
        Ok(records)
    }

    fn read_record(&self, path: &Path) -> Result<Option<Record>, ClientOwnerError> {
        match hellas_private::read_bounded_regular_file(path, Reshape::MAX_ENCODED_SIZE * 2 + 1024)
        {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn write(&self, path: &Path, record: &Record) -> Result<(), ClientOwnerError> {
        self.root
            .durability()
            .write_atomically(path, ".pending", &serde_json::to_vec(record)?)?;
        Ok(())
    }

    pub(crate) async fn claim(
        &self,
        provider: iroh::EndpointId,
        funding: &Funding,
    ) -> Result<(), ClientOwnerError> {
        let network = self.chain.network();
        let _serial = self.serial.lock().await;
        let path = self.path(provider);
        for (found, mut record, reshape) in self.records()? {
            if found != path {
                continue;
            }
            if funding.get(hellas_kernel::Side::A)
                != one_coin(
                    Reshape::output_ids(network, reshape.inputs(), reshape.outputs()).as_slice()[0],
                )
                .get(hellas_kernel::Side::A)
            {
                return Err(ClientOwnerError::Record("offer funding differs"));
            }
            record.state = FundingState::Offered;
            self.write(&path, &record)?;
        }
        Ok(())
    }

    #[cfg(all(test, feature = "integration-tests"))]
    pub(crate) async fn fund(
        &self,
        chain: &RemoteLightClient,
        provider: iroh::EndpointId,
        need: u64,
        timeout: Duration,
    ) -> Result<Funding, ClientOwnerError> {
        self.fund_with_approval(
            chain,
            provider,
            need,
            FundingControls {
                deadline: crate::client_chain::Deadline::after(timeout),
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
            hellas_kernel::CoinDelegation::Plain(self.delegate),
            controls,
        )
    }

    pub(crate) async fn fund_scoped(
        &self,
        chain: &RemoteLightClient,
        provider: iroh::EndpointId,
        need: u64,
        delegation: hellas_kernel::CoinDelegation,
        controls: FundingControls<'_>,
    ) -> Result<Funding, ClientOwnerError> {
        if need == 0 && delegation == hellas_kernel::CoinDelegation::None {
            let empty = List::empty(CoinId::from_bytes([0; CoinId::LENGTH]));
            return Ok(Funding::new(empty.clone(), empty));
        }
        if delegation.key() != Some(self.delegate) {
            return Err(ClientOwnerError::Record("funding delegation"));
        }
        let network = self.chain.network();
        let FundingControls {
            deadline,
            approval,
            mut before_sign,
        } = controls;
        tokio::time::timeout_at(deadline.at(), async {
            let _serial = self.serial.lock().await;
            let path = self.path(provider);
            if let Some(gate) = approval {
                let reservation = gate.reservation(network, provider);
                let archive = self.unsettled_intent(reservation)?;
                if archive.try_exists()? {
                    let bytes = hellas_private::read_bounded_regular_file(
                        &archive,
                        Reshape::MAX_ENCODED_SIZE * 2 + 1024,
                    )?;
                    let record: Record = serde_json::from_slice(&bytes)?;
                    let (record_network, record_provider, archived) = self.decode(&record)?;
                    if record_network != network
                        || record_provider != provider
                        || archived.outputs().as_slice()[0].delegation() != delegation
                        || record.need != need
                        || record.reservation != Some(reservation)
                        || record.state != FundingState::Pending
                    {
                        return Err(ClientOwnerError::Record("funding archive identity"));
                    }
                    let active = self.read_record(&path)?;
                    if active.as_ref().is_some_and(|active| {
                        active.state == FundingState::Pending
                            && active.reservation != Some(reservation)
                    }) {
                        return Err(ClientOwnerError::Record(
                            "another funding intent is pending",
                        ));
                    }
                    if active.as_ref().is_some_and(|active| {
                        active.reservation == Some(reservation)
                            && active.state != FundingState::Pending
                    }) {
                        return Err(ClientOwnerError::Record(
                            "funding reservation is already consumed",
                        ));
                    }
                    if active.as_ref().is_some_and(|active| {
                        active.reservation == Some(reservation)
                            && (active.reshape != record.reshape
                                || active.need != record.need
                                || active.network != record.network
                                || active.provider != record.provider)
                    }) {
                        return Err(ClientOwnerError::Record(
                            "funding archive differs from active intent",
                        ));
                    }
                    if active
                        .as_ref()
                        .is_none_or(|active| active.reservation != Some(reservation))
                    {
                        self.write(&path, &record)?;
                    }
                }
            }
            let mut reserved = BTreeSet::new();
            for (found, mut record, reshape) in self.records()? {
                let record_network =
                    NetworkId::new(&record.network).ok_or(ClientOwnerError::Record("network"))?;
                let coin = Reshape::output_ids(record_network, reshape.inputs(), reshape.outputs())
                    .as_slice()[0];
                if found == path {
                    if record.state == FundingState::Pending {
                        if reshape.outputs().as_slice()[0].delegation() != delegation
                            || record.need != need
                        {
                            return Err(ClientOwnerError::Record(
                                "pending funding differs from quote",
                            ));
                        }
                        if let Some(gate) = approval {
                            let reservation = record
                                .reservation
                                .ok_or(ClientOwnerError::Record("untagged pending funding"))?;
                            if reservation != gate.reservation(network, provider) {
                                return Err(ClientOwnerError::Record(
                                    "funding reservation mismatch",
                                ));
                            }
                            gate.recover(reservation, record.need).await.map_err(|_| {
                                ClientOwnerError::Record("funding approval recovery denied")
                            })?;
                        }
                        if let Some(bind) = before_sign.take() {
                            bind()?;
                        }
                        let funding = match self
                            .finish(
                                chain,
                                network,
                                &reshape,
                                (record.floor_height, record.floor_payload),
                            )
                            .await
                        {
                            Err(ClientOwnerError::InputsSpent) => {
                                record.state = FundingState::Conflicted;
                                self.write(&path, &record)?;
                                return Err(ClientOwnerError::InputsSpent);
                            }
                            result => result?,
                        };
                        if record.need == need {
                            return Ok(funding);
                        }
                    }
                } else if record_network == network && record.state != FundingState::Conflicted {
                    reserved.extend(reshape.inputs().iter().copied());
                    reserved.insert(coin);
                }
            }
            let plan = {
                let mut blocks = chain.finalized_blocks().await?;
                loop {
                    match OwnerReshape::split_avoiding(
                        chain, network, self.owner, need, delegation, &reserved,
                    )
                    .await
                    {
                        Err(CoinOwnerError::Query(
                            QueryError::StateUnavailable(_) | QueryError::ChannelClosed,
                        )) => blocks.next().await?,
                        result => break result?,
                    }
                }
            };
            let floor = plan
                .floor()
                .ok_or(ClientOwnerError::Record("missing finalized planning root"))?;
            let reservation = if let Some(gate) = approval {
                let reservation = gate.reservation(network, provider);
                if self.funding_at_limit()? {
                    return Err(ClientOwnerError::Record("too many live funding intents"));
                }
                gate.reserve(reservation, need)
                    .await
                    .map_err(|_| ClientOwnerError::Record("application funding denied"))?;
                Some(reservation)
            } else {
                None
            };
            if let Some(bind) = before_sign.take() {
                bind()?;
            }
            let assertion = self
                .authenticator
                .assert(Digest::from(*plan.payload_hash().as_bytes()))
                .await?;
            let Tx::Owner(reshape) = plan.authorize(kernel_auth(&self.public, &assertion)?)? else {
                return Err(ClientOwnerError::Record("owner reshape"));
            };
            let mut bytes = vec![0; Reshape::MAX_ENCODED_SIZE];
            let written = reshape.write_to(&mut bytes);
            bytes.truncate(written);
            let record = Record {
                network: network.as_str().into(),
                provider: provider.to_string(),
                need,
                reservation,
                reshape: hex::encode(bytes),
                state: FundingState::Pending,
                floor_height: floor.0,
                floor_payload: floor.1,
            };
            if let Some(reservation) = reservation {
                let history = self.root.join("funding-intents");
                self.root.durability().create_dir_all(&history)?;
                let archive = self.reservation_path("funding-intents", reservation);
                if archive.try_exists()? {
                    return Err(ClientOwnerError::Record("reservation identity reused"));
                }
                self.write(&archive, &record)?;
            }
            self.write(&path, &record)?;
            let result = self.finish(chain, network, &reshape, floor).await;
            if matches!(result, Err(ClientOwnerError::InputsSpent)) {
                for (found, mut record, _) in self.records()? {
                    if found == path {
                        record.state = FundingState::Conflicted;
                        self.write(&path, &record)?;
                    }
                }
            }
            result
        })
        .await
        .map_err(|_| ClientOwnerError::Timeout(deadline.budget()))?
    }

    async fn finish(
        &self,
        chain: &RemoteLightClient,
        network: NetworkId,
        reshape: &Reshape,
        floor: (u64, [u8; 32]),
    ) -> Result<Funding, ClientOwnerError> {
        let coin = Reshape::output_ids(network, reshape.inputs(), reshape.outputs()).as_slice()[0];
        let mut submitted = false;
        let mut blocks = chain.finalized_blocks().await?;
        loop {
            let keys = std::iter::once(coin)
                .chain(reshape.inputs().iter().copied())
                .map(ObjectKey::Coin)
                .collect();
            let snapshot = match chain.get_objects(keys).await {
                Err(QueryError::StateUnavailable(_) | QueryError::ChannelClosed) => {
                    blocks.next().await?;
                    continue;
                }
                result => result?.ok_or(CoinOwnerError::NoSnapshot)?,
            };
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
            if let Some(actual) = snapshot.coin(coin)? {
                let expected = reshape.outputs().as_slice()[0];
                if actual.owner != self.owner.into()
                    || actual.delegation != expected.delegation()
                    || actual.value != expected.value()
                {
                    return Err(ClientOwnerError::Record("finalized funding output"));
                }
                return Ok(one_coin(coin));
            }
            for input in reshape.inputs().iter() {
                if snapshot.coin(*input)?.is_none() {
                    return Err(ClientOwnerError::InputsSpent);
                }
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
#[expect(
    clippy::disallowed_methods,
    reason = "inventory class A/B/C: test timing fixtures pending their rollout"
)]
mod tests;

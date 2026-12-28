//! One wallet per controller on a particular chain. The prompt lock outlives
//! these short transactions. A cancelled SQL worker is drained by Facts.
use super::*;
use hellas_channel::work_store::{
    StorageError,
    facts::{Facts, uint},
};
use sqlx::{Connection, SqliteConnection, query_file, query_file_as, sqlite::SqliteConnectOptions};

static SCHEMA: sqlx::migrate::Migrator = sqlx::migrate!("./wallet_migrations");
const DATABASE: &str = "wallet.sqlite";

pub(super) type Result<T> = std::result::Result<T, ClientOwnerError>;
pub(super) const INVALID: ClientOwnerError = ClientOwnerError::Record("inconsistent wallet facts");

#[derive(Clone, Copy)]
pub(super) struct Wallet<'a> {
    pub chain: &'a ChainDir,
    pub principal: PrincipalId,
    pub delegate: Key,
}

impl Wallet<'_> {
    pub fn root(self) -> StoreLocation {
        self.chain.client().child("owners").child(format!(
            "{}-{}",
            hex::encode(self.principal.as_bytes()),
            hex::encode(self.delegate.as_bytes())
        ))
    }

    pub async fn inspect(self) -> Result<Option<SqliteConnection>> {
        let root = self.root();
        let path = root.join(DATABASE);
        if !path.try_exists()? {
            return Ok(None);
        }
        let mut db = Facts::inspect_schema(&path, &SCHEMA).await?;
        self.check(&mut db).await?;
        Ok(Some(db))
    }

    pub async fn read(self) -> Result<Option<SqliteConnection>> {
        match self.inspect().await {
            // Schema committed, but the initial identity insert did not.
            Err(ClientOwnerError::Sqlx(sqlx::Error::RowNotFound)) => {}
            // SQLite creates the file before the schema transaction commits.
            // Never open an incompatible, populated store for writing.
            Err(ClientOwnerError::Storage(StorageError::Incompatible { path }))
                if path == self.root().join(DATABASE) =>
            {
                let options = SqliteConnectOptions::new().filename(&path).read_only(true);
                let mut db = SqliteConnection::connect_with(&options).await?;
                if query_file!("queries/wallet_empty.sql")
                    .fetch_one(&mut db)
                    .await?
                    .objects
                    != 0
                {
                    // A concurrent first opener may have finished since the
                    // failed inspection. Recheck its schema and identity.
                    return self.inspect().await;
                }
            }
            other => return other,
        }
        // Facts rechecks for zero tables under BEGIN IMMEDIATE. The conditional
        // identity insert also refuses to rebind any existing wallet facts.
        drop(self.open(true).await?);
        self.inspect().await
    }

    pub async fn open(self, create: bool) -> Result<Facts> {
        let root = self.root();

        // Observers can publish a verified close while another setup is
        // attaching. Never hold this lock during external calls.
        let mut retries = 40;
        let mut db = loop {
            match Facts::open_schema(&root, "wallet", DATABASE, &SCHEMA, create).await {
                Err(StorageError::Locked { .. }) if retries > 0 => {
                    retries -= 1;
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "short SQLite lock backoff, independent of chain time"
                    )]
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                result => break result?,
            }
        };
        if create {
            let mut tx = db.begin().await?;
            query_file!(
                "queries/wallet_bind.sql",
                self.chain.state_key(),
                self.chain.network_id(),
                self.principal.as_bytes().as_slice(),
                self.delegate.as_bytes().as_slice(),
            )
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        self.check(db.connection()?).await?;
        Ok(db)
    }

    async fn check(self, db: &mut SqliteConnection) -> Result<()> {
        let row = query_file!("queries/wallet_identity.sql")
            .fetch_one(db)
            .await?;
        if row.chain_key != self.chain.state_key()
            || row.network != self.chain.network_id()
            || row.principal != self.principal.as_bytes()
            || row.delegate != self.delegate.as_bytes()
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

pub(super) fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| INVALID)
}

#[derive(PartialEq, Eq)]
pub(super) struct Row {
    pub id: Vec<u8>,
    pub app: Option<Vec<u8>>,
    pub provider: Vec<u8>,
    pub requested: Vec<u8>,
    pub approved: Option<Vec<u8>>,
    pub coin: Vec<u8>,
    pub inputs: Vec<u8>,
    pub delegation: Vec<u8>,
    pub change_value: Option<Vec<u8>>,
    pub floor_height: Vec<u8>,
    pub floor_payload: Vec<u8>,
    pub signed: Option<Vec<u8>>,
    pub state: String,
}

impl Row {
    pub fn new(
        provider: iroh::EndpointId,
        app: Option<[u8; 16]>,
        plan: &OwnerReshape,
    ) -> Result<Self> {
        let floor = plan.floor().ok_or(INVALID)?;
        let outputs = plan.outputs().as_slice();
        let amount = outputs[0].value().to_be_bytes().to_vec();
        Ok(Self {
            id: rand::random::<[u8; 16]>().to_vec(),
            app: app.map(|a| a.to_vec()),
            provider: provider.as_bytes().to_vec(),
            requested: amount,
            approved: None,
            coin: plan.output_ids().as_slice()[0].to_bytes().to_vec(),
            inputs: plan.inputs().iter().flat_map(|id| id.to_bytes()).collect(),
            delegation: encode_kernel(&outputs[0].delegation()),
            change_value: outputs
                .get(1)
                .map(|change| change.value().to_be_bytes().to_vec()),
            floor_height: floor.0.to_be_bytes().to_vec(),
            floor_payload: floor.1.to_vec(),
            signed: None,
            state: "Pending".into(),
        })
    }

    pub fn amount(&self) -> Result<u64> {
        Ok(uint(&self.requested)?)
    }

    pub fn check_pending(
        &self,
        provider: iroh::EndpointId,
        app: Option<[u8; 16]>,
        replay: Option<[u8; 16]>,
    ) -> Result<()> {
        if self.provider != provider.as_bytes()
            || self.state != "Pending"
            || self.app.as_deref() != app.as_ref().map(|a| a.as_slice())
            || replay.is_some_and(|id| self.id != id || self.signed.is_none())
        {
            return Err(ClientOwnerError::Record("funding reservation mismatch"));
        }
        Ok(())
    }

    pub fn delegation(&self) -> Result<CoinDelegation> {
        CoinDelegation::decode_exact(&self.delegation).map_err(|_| INVALID)
    }

    fn inputs(&self) -> Result<&[[u8; 32]]> {
        let (inputs, []) = self.inputs.as_chunks() else {
            return Err(INVALID);
        };
        Ok(inputs)
    }

    pub fn plan(&self, wallet: Wallet<'_>) -> Result<OwnerReshape> {
        let delegation = self.delegation()?;
        if delegation.key() != Some(wallet.delegate) {
            return Err(INVALID);
        }
        let inputs = self
            .inputs()?
            .iter()
            .copied()
            .map(CoinId::from_bytes)
            .collect::<Vec<_>>();
        let plan = OwnerReshape::restore_split(
            wallet.chain.network(),
            &inputs,
            hellas_kernel::Payout::with_delegation(
                Key::from_bytes(*wallet.principal.as_bytes()),
                delegation,
                self.amount()?,
            ),
            self.change_value.as_deref().map(uint).transpose()?,
            (uint(&self.floor_height)?, fixed(&self.floor_payload)?),
        )?;
        if self.coin != plan.output_ids().as_slice()[0].to_bytes() {
            return Err(INVALID);
        }
        Ok(plan)
    }

    pub fn signed(&self, plan: OwnerReshape) -> Result<Reshape> {
        let bytes = self.signed.as_deref().ok_or(INVALID)?;
        let reshape = Reshape::decode_exact(bytes).map_err(|_| INVALID)?;
        if plan.inputs().as_slice() != reshape.inputs().as_slice()
            || plan.outputs().as_slice() != reshape.outputs().as_slice()
        {
            return Err(INVALID);
        }
        plan.authorize(reshape.auth().clone())?;
        Ok(reshape)
    }

    pub async fn select(
        db: &mut SqliteConnection,
        pending: Option<iroh::EndpointId>,
        app: Option<[u8; 16]>,
        coin: Option<CoinId>,
    ) -> Result<Option<Self>> {
        let coin = coin.map(|id| id.to_bytes());
        let rows = query_file_as!(
            Row,
            "queries/wallet_select.sql",
            None::<&[u8]>,
            pending.as_ref().map(|p| p.as_bytes().as_slice()),
            app.as_ref().map(|a| a.as_slice()),
            coin.as_ref().map(|c| c.as_slice()),
        )
        .fetch_all(db)
        .await?;
        if rows.len() > 1 {
            return Err(ClientOwnerError::Record("conflicting wallet reservations"));
        }
        Ok(rows.into_iter().next())
    }

    pub async fn get(db: &mut SqliteConnection, id: &[u8]) -> Result<Self> {
        let none = None::<&[u8]>;
        Ok(
            query_file_as!(Row, "queries/wallet_select.sql", id, none, none, none)
                .fetch_one(db)
                .await?,
        )
    }

    async fn check_capacity(&self, db: &mut SqliteConnection) -> Result<()> {
        if self.app.is_some()
            && query_file!("queries/wallet_capacity.sql")
                .fetch_one(&mut *db)
                .await?
                .live
                >= 4096
        {
            return Err(ClientOwnerError::Record("too many live funding intents"));
        }
        Ok(())
    }

    pub async fn insert(&self, db: &mut SqliteConnection) -> Result<()> {
        self.check_capacity(db).await?;
        query_file!(
            "queries/wallet_reserve.sql",
            self.id,
            self.app,
            self.provider,
            self.requested,
            self.approved,
            self.coin,
            self.inputs,
            self.delegation,
            self.change_value,
            self.floor_height,
            self.floor_payload,
            self.signed,
            self.state,
        )
        .execute(&mut *db)
        .await?;
        self.claim_coins(db).await
    }

    pub async fn approve(&self, db: &mut Facts) -> Result<()> {
        let mut tx = db.begin().await?;
        if query_file!("queries/wallet_approve.sql", self.id)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            != 1
        {
            tx.rollback().await?;
            return Err(INVALID);
        }
        tx.commit().await?;
        Ok(())
    }

    async fn claim_coins(&self, db: &mut SqliteConnection) -> Result<()> {
        for coin in self
            .inputs()?
            .iter()
            .map(|bytes| bytes.as_slice())
            .chain(std::iter::once(self.coin.as_slice()))
        {
            query_file!("queries/wallet_claim.sql", coin, self.id)
                .execute(&mut *db)
                .await?;
        }
        Ok(())
    }

    pub async fn transition(&self, db: &mut SqliteConnection, state: &str) -> Result<()> {
        if self.state == state {
            return Ok(());
        }
        if !matches!(
            (self.state.as_str(), state),
            ("Pending", "Offered" | "Conflicted") | ("Offered", "Closed" | "Pending")
        ) {
            return Err(INVALID);
        }
        if query_file!("queries/wallet_transition.sql", state, self.id, self.state)
            .execute(&mut *db)
            .await?
            .rows_affected()
            != 1
        {
            return Err(INVALID);
        }
        if matches!(state, "Closed" | "Conflicted") {
            query_file!("queries/wallet_release.sql", self.id)
                .execute(db)
                .await?;
        }
        Ok(())
    }
}

pub(super) async fn claims(db: &mut SqliteConnection) -> Result<BTreeSet<CoinId>> {
    if query_file!("queries/wallet_invalid.sql")
        .fetch_one(&mut *db)
        .await?
        .broken
        != 0
    {
        return Err(INVALID);
    }
    query_file!("queries/wallet_claims.sql")
        .fetch_all(db)
        .await?
        .into_iter()
        .map(|row| Ok(CoinId::from_bytes(fixed(&row.coin)?)))
        .collect()
}

#[cfg(test)]
#[tokio::test]
async fn interrupted_wallet_approval_stops_provider_failover() {
    use crate::paid_client::tests::CommitInterruption;
    use hellas_kernel::Payout;

    for interruption in CommitInterruption::ALL {
        let fixture = crate::test_support::PaidFixture::new();
        let wallet = Wallet {
            chain: &fixture.config.chain,
            principal: hellas_authority::test_support::principal(1).0,
            delegate: crate::test_support::signer(1).party_key(),
        };
        let provider = iroh::SecretKey::from_bytes(&[3; 32]).public();
        let owner = Key::from_bytes(*wallet.principal.as_bytes());
        let plan = OwnerReshape::restore_split(
            wallet.chain.network(),
            &[CoinId::from_bytes([1; 32])],
            Payout::delegated(owner, Some(wallet.delegate), 200),
            None,
            (1, [6; 32]),
        )
        .unwrap();
        let mut row = Row::new(provider, Some([7; 16]), &plan).unwrap();
        let mut db = wallet.open(true).await.unwrap();
        let mut tx = db.begin().await.unwrap();
        row.insert(&mut tx).await.unwrap();
        tx.commit().await.unwrap();

        let hook = db.pause_next_statement().await;
        interruption
            .check(hook, async {
                row.approve(&mut db).await?;
                Ok(())
            })
            .await;
        assert!(matches!(db.check_authority(), Err(StorageError::Poisoned)));
        db.close().await;

        // SQLite completed the interrupted commit. A retry must see the
        // original approval, with no signature and both coin claims intact.
        let mut reopened = wallet.read().await.unwrap().unwrap();
        row.approved = Some(row.requested.clone());
        assert!(Row::get(&mut reopened, &row.id).await.unwrap() == row);
        assert_eq!(claims(&mut reopened).await.unwrap().len(), 2);
    }
}

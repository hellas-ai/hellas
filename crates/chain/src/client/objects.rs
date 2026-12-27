use super::*;
use crate::domain::{Object, ObjectKey};
use commonware_codec::DecodeExt as _;
use std::collections::{BTreeMap, BTreeSet};

type OwnerCursor = Option<(SettlementKey, Option<ObjectId>)>;

/// The caller's keys as one set, refusing more than the limit as given,
/// before duplicates collapse.
fn key_set(keys: Vec<ObjectKey>) -> Result<BTreeSet<ObjectId>, QueryError> {
    if keys.len() > crate::proof_verify::MAX_CURRENT_KEYS {
        return Err(QueryError::InvalidTransaction(
            "at most 32 object keys are allowed".into(),
        ));
    }
    Ok(keys.into_iter().map(ObjectKey::id).collect())
}

/// The one object request both routes share: `keys`, plus one holdings page
/// of `owner` after its cursor.
fn request(keys: &BTreeSet<ObjectId>, owner: OwnerCursor) -> GetObjectProofsRequest {
    GetObjectProofsRequest {
        object_ids: keys.iter().map(|key| key.to_vec()).collect(),
        payload: None,
        owner: owner.map(|(owner, _)| owner.to_bytes().to_vec()),
        owner_after_key: owner.and_then(|(_, after)| after).map(|key| key.to_vec()),
    }
}

pub(super) async fn read(
    client: &RemoteLightClient,
    keys: Vec<ObjectKey>,
    owner: OwnerCursor,
) -> Result<Option<Verified<ObjectSnapshot>>, QueryError> {
    let keys = key_set(keys)?;
    let asked = client.sources.ask();
    let response = asked
        .source
        .read_within(client.read_limit(&asked.source), |client| {
            let request = request(&keys, owner);
            async move {
                client
                    .get_object_proofs(request)
                    .await
                    .map_err(QueryError::from)
            }
        })
        .await;
    let verified = match response {
        Ok(response) if response.block.is_none() => Ok(None),
        Ok(response) => verify(client, response, keys, owner).await.map(Some),
        Err(error) => Err(error),
    };
    client.sources.commit(
        &asked,
        Tip::Applied,
        true,
        client.lag_limit(&asked.source),
        verified,
        |verified| verified.block.height,
    )
}

async fn verify(
    client: &RemoteLightClient,
    response: GetObjectProofsResponse,
    keys: BTreeSet<ObjectId>,
    owner: OwnerCursor,
) -> Result<Verified<ObjectSnapshot>, QueryError> {
    let verifier = client.proof_verifier.clone();
    let verify = move || {
        verifier.verify_objects(
            response,
            &keys,
            FinalizedBlockQuery::Latest,
            owner.map(|(owner, after)| (owner, after.map(|key| key.0))),
        )
    };
    // Native proof checks decode certified transactions and verify signatures off the RPC task.
    #[cfg(all(feature = "client", not(target_family = "wasm")))]
    let checked = tokio::task::spawn_blocking(verify)
        .await
        .map_err(|error| QueryError::Remote(format!("object proof task failed: {error}")))?;
    #[cfg(any(not(feature = "client"), target_family = "wasm"))]
    let checked = verify();
    checked.map_err(|error| QueryError::Remote(error.to_string()))
}

/// Unproven object reads from a peer the operator configured as trusted.
///
/// It returns plain values and implements no read trait, so nothing that moves
/// funds can be handed its replies; those take [`Verified`] reads from a
/// [`RemoteLightClient`].
#[derive(Clone)]
pub struct TrustedReader {
    connection: std::sync::Arc<Connection>,
    network: hellas_kernel::NetworkId,
}

impl TrustedReader {
    /// Connect to a peer the caller explicitly trusts, such as its own node.
    pub async fn connect(
        addr: impl Into<String>,
        network: hellas_kernel::NetworkId,
    ) -> Result<Self, QueryError> {
        Ok(Self {
            connection: std::sync::Arc::new(
                Connection::open_with_limits(addr.into(), Limits::default()).await?,
            ),
            network,
        })
    }

    pub async fn get_objects(
        &self,
        keys: Vec<ObjectKey>,
    ) -> Result<Option<ObjectSnapshot>, QueryError> {
        self.read(key_set(keys)?, None).await
    }

    pub async fn get_holdings(
        &self,
        owner: SettlementKey,
        after: Option<ObjectKey>,
    ) -> Result<Option<ObjectSnapshot>, QueryError> {
        self.read(BTreeSet::new(), Some((owner, after.map(ObjectKey::id))))
            .await
    }

    async fn read(
        &self,
        keys: BTreeSet<ObjectId>,
        owner: OwnerCursor,
    ) -> Result<Option<ObjectSnapshot>, QueryError> {
        let response = self
            .connection
            .read(|client| {
                let request = request(&keys, owner);
                async move { client.get_objects(request).await.map_err(QueryError::from) }
            })
            .await?;
        let Some(snapshot) = response.snapshot else {
            return Ok(None);
        };
        let invalid = |what: &str| QueryError::Remote(format!("invalid {what} in object reply"));
        let mut objects = BTreeMap::new();
        for entry in response.objects {
            let key = ObjectId::from(
                <[u8; 32]>::try_from(entry.object_id.as_slice()).map_err(|_| invalid("key"))?,
            );
            if let Some(bytes) = entry.object {
                objects.insert(key, Object::decode(bytes).map_err(|_| invalid("object"))?);
            }
        }
        let snapshot =
            ObjectSnapshot::new(self.network, latest_block_from_proto(snapshot)?, 0, objects);
        let Some(page) = response.owner_page else {
            return Ok(Some(snapshot));
        };
        let keys = page
            .holdings
            .iter()
            .map(|key| <[u8; 32]>::try_from(key.as_slice()).map(ObjectId::from))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("holding"))?;
        let count = page.summary.ok_or_else(|| invalid("owner summary"))?.count;
        snapshot.with_holdings(keys, page.offset, count).map(Some)
    }
}

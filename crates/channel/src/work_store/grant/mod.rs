use super::channel::funding::JobOutcome;
use crate::model::grant::{ChannelClient, ChannelId, GrantJobAuthorizationV1};
use crate::model::work::WorkResult;
use hellas_auth::Signature;
use hellas_auth::authority::GrantId;
use serde::{Deserialize, Serialize};
pub mod codec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantChannelState {
    pub id: ChannelId,
    pub grant: GrantId,
    pub generation: u64,
    pub client: ChannelClient,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantOutcome {
    Finished,
    Failed,
    Released,
    Indeterminate,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedResult {
    #[serde(with = "codec::record")]
    pub result: WorkResult,
    pub signature: Signature,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantTerminal {
    pub outcome: GrantOutcome,
    pub authorization: GrantJobAuthorizationV1,
    pub client_signature: Signature,
    pub provider_signature: Signature,
    pub result: Option<SignedResult>,
}
impl GrantOutcome {
    const ALL: [Self; 4] = [
        Self::Finished,
        Self::Failed,
        Self::Released,
        Self::Indeterminate,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Finished => "finished",
            Self::Failed => "failed",
            Self::Released => "released",
            Self::Indeterminate => "indeterminate",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|outcome| outcome.name() == name)
    }
}
impl JobOutcome for GrantTerminal {
    fn name(&self) -> &'static str {
        self.outcome.name()
    }
}

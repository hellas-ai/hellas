//! Live response generations; weak entries never retain abandoned output.
use super::{NodeStore, NodeStoreError};
use crate::content::ContentBinding;
use crate::grant_service::Delivery;
use crate::model::grant::records::GrantError;
use hellas_auth::authority::{PrincipalId, UnixMillis};
use hellas_channel::work::admission::Cancellation;
use std::sync::Weak;

pub(crate) enum DeliveryEntry {
    Work(Weak<Delivery>),
    Content(Weak<ContentBinding>),
    WorkContent(Weak<ContentBinding>),
}
impl DeliveryEntry {
    pub(super) fn cancellation(&self) -> Option<Cancellation> {
        match self {
            Self::Work(w) => w.upgrade().map(|d| d.cancellation().clone()),
            Self::Content(w) | Self::WorkContent(w) => w.upgrade().map(|d| d.cancellation.clone()),
        }
    }
    fn refresh(&self, store: &NodeStore, now: UnixMillis) {
        match self {
            Self::Work(w) => {
                if let Some(d) = w.upgrade() {
                    let _ = d.refresh(store, now);
                }
            }
            Self::Content(w) | Self::WorkContent(w) => {
                if let Some(d) = w.upgrade() {
                    let _ = d.refresh(store, now);
                }
            }
        }
    }
}

const MAX_DELIVERIES: usize = 1024;
impl DeliveryEntry {
    fn per_subject(&self) -> usize {
        match self {
            Self::Content(_) => 64,
            Self::Work(_) => super::store::MAX_OPEN_JOBS,
            // During handoff each job has an upload scope and an execution
            // scope. Neither should consume a result stream's slot.
            Self::WorkContent(_) => 2 * super::store::MAX_OPEN_JOBS,
        }
    }
}

impl NodeStore {
    pub(crate) fn delivering(&self, id: hellas_auth::Digest) -> bool {
        self.deliveries.iter().any(|(_, entry)|
            matches!(entry, DeliveryEntry::Work(w) if w.upgrade().is_some_and(|d| d.id == id)))
    }

    pub(crate) fn register_delivery(
        &mut self,
        subject: PrincipalId,
        entry: DeliveryEntry,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.refresh_deliveries(now);
        if self.deliveries.len() >= MAX_DELIVERIES
            || self
                .deliveries
                .iter()
                .filter(|(owner, other)| {
                    *owner == subject
                        && std::mem::discriminant(other) == std::mem::discriminant(&entry)
                })
                .count()
                >= entry.per_subject()
        {
            return Err(GrantError::StateCapacity.into());
        }
        self.deliveries.push((subject, entry));
        Ok(())
    }

    pub(crate) fn refresh_deliveries(&mut self, now: UnixMillis) {
        for (_, delivery) in &self.deliveries {
            delivery.refresh(self, now);
        }
        self.prune_deliveries();
    }

    fn prune_deliveries(&mut self) {
        self.deliveries
            .retain(|(_, weak)| weak.cancellation().is_some_and(|c| !c.is_cancelled()));
    }
}

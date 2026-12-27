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
/// The last slots go only to subjects holding fewer than `RESERVED_EACH`, so
/// filling them takes at least `RESERVED_DELIVERIES / RESERVED_EACH` = 32
/// subjects however many streams each opens. The rest still covers every open
/// job at once: a result stream, an upload scope and an execution scope each.
const RESERVED_DELIVERIES: usize = 256;
const _: () = assert!(MAX_DELIVERIES - RESERVED_DELIVERIES == 3 * super::store::MAX_OPEN_JOBS);
/// Enough for a job, its content scopes and a few reads or reconnects.
const RESERVED_EACH: usize = 8;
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
        self.prune_deliveries();
        if !self.has_room(subject, &entry) {
            // Only a refusal needs the authority of every held response
            // rechecked: those that lost theirs give up their slots.
            self.refresh_deliveries(now);
            if !self.has_room(subject, &entry) {
                return Err(GrantError::StateCapacity.into());
            }
        }
        self.deliveries.push((subject, entry));
        Ok(())
    }

    fn has_room(&self, subject: PrincipalId, entry: &DeliveryEntry) -> bool {
        let kind = std::mem::discriminant(entry);
        let (mut held, mut same_kind) = (0, 0);
        for (_, other) in self
            .deliveries
            .iter()
            .filter(|(owner, _)| *owner == subject)
        {
            held += 1;
            same_kind += usize::from(std::mem::discriminant(other) == kind);
        }
        let limit = if held < RESERVED_EACH {
            MAX_DELIVERIES
        } else {
            MAX_DELIVERIES - RESERVED_DELIVERIES
        };
        self.deliveries.len() < limit && same_kind < entry.per_subject()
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

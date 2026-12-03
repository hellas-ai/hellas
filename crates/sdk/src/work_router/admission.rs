//! Bounded admission for endpoints that have not proved an application credential.
//! Transport keys identify buckets; they never establish service authority.
use hellas_wire::{WireCode, WireStatus, admission::Bucket};
use iroh::EndpointId;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

const BURST: u32 = 8;
const REFILL: Duration = Duration::from_secs(2);
const MAX_PEERS: usize = 512;

struct Peer {
    bucket: Bucket,
    active: u32,
}

#[derive(Clone, Default)]
pub(super) struct UnverifiedAdmission(Arc<Mutex<HashMap<EndpointId, Peer>>>);

impl UnverifiedAdmission {
    pub(super) fn admit(
        &self,
        peer: EndpointId,
        now: SystemTime,
    ) -> Result<UnverifiedConnection, WireStatus> {
        let mut buckets = self
            .0
            .lock()
            .map_err(|_| WireStatus::new(WireCode::Unavailable, "Work admission is unavailable"))?;
        if !buckets.contains_key(&peer) && buckets.len() >= MAX_PEERS {
            buckets.retain(|_, peer| {
                peer.bucket.refill(now, BURST, REFILL);
                peer.active != 0 || peer.bucket.tokens < BURST
            });
            if buckets.len() >= MAX_PEERS {
                return Err(capacity());
            }
        }
        let entry = buckets.entry(peer).or_insert(Peer {
            bucket: Bucket::full(BURST, now),
            active: 0,
        });
        entry.bucket.refill(now, BURST, REFILL);
        if entry.bucket.tokens == 0 || entry.active >= BURST {
            return Err(capacity());
        }
        entry.bucket.tokens -= 1;
        entry.active += 1;
        Ok(UnverifiedConnection {
            admission: self.clone(),
            peer,
            authenticated: false,
        })
    }
}

/// Pending connections retain this lease until grant authentication or paid work
/// acceptance returns the token. Failed attempts consume it.
pub(super) struct UnverifiedConnection {
    admission: UnverifiedAdmission,
    peer: EndpointId,
    authenticated: bool,
}
impl UnverifiedConnection {
    pub(super) fn authenticated(mut self) {
        self.authenticated = true;
    }
}
impl Drop for UnverifiedConnection {
    fn drop(&mut self) {
        if let Ok(mut buckets) = self.admission.0.lock()
            && let Some(peer) = buckets.get_mut(&self.peer)
        {
            peer.active = peer.active.saturating_sub(1);
            if self.authenticated {
                peer.bucket.tokens = (peer.bucket.tokens + 1).min(BURST);
            }
        }
    }
}

pub(super) fn capacity() -> WireStatus {
    WireStatus::new(
        WireCode::ResourceExhausted,
        "Work connection admission is at capacity",
    )
}

#[cfg(test)]
mod tests;

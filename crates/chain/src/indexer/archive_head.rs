//! Marshal's latest selector uses the highest finalization certificate. The
//! matching finalized block supplies chain time. Their writes can complete in
//! either order; gap repair may also write older blocks after the tip.
use crate::domain::Digest;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub(crate) struct ArchiveHead(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    certificate: Option<(u64, Digest)>,
    timestamp_ms: Option<u64>,
    pending_block: Option<(u64, Digest, u64)>,
}

impl ArchiveHead {
    pub(crate) fn certificate(&self, height: u64, digest: Digest) {
        let mut state = self.0.lock().expect("archive head lock poisoned");
        if Some(height) > state.certificate.map(|(h, _)| h) {
            state.certificate = Some((height, digest));
            state.timestamp_ms = state
                .pending_block
                .and_then(|(h, d, time)| ((h, d) == (height, digest)).then_some(time));
        }
    }

    pub(crate) fn block(&self, height: u64, digest: Digest, timestamp_ms: u64) {
        let mut state = self.0.lock().expect("archive head lock poisoned");
        if state.certificate == Some((height, digest)) {
            state.timestamp_ms = Some(timestamp_ms);
        } else if Some(height) > state.certificate.map(|(h, _)| h) {
            state.pending_block = Some((height, digest, timestamp_ms));
        }
    }

    pub(crate) fn snapshot(&self) -> (Option<(u64, Digest)>, Option<u64>) {
        let state = self.0.lock().expect("archive head lock poisoned");
        (state.certificate, state.timestamp_ms)
    }
}

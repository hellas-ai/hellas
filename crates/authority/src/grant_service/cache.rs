//! Revocable output bodies.
use super::*;
use hellas_channel::work::admission::Cancellation;

pub(crate) struct ResultCache {
    body: Mutex<Body>,
    cancellation: Cancellation,
    changed: Arc<Notify>,
    delivery_changed: Arc<Notify>,
}
pub(super) struct Body {
    pub(super) retained: bool,
    pub(super) events: Vec<OutputEventEnvelope>,
    pub(super) bytes: usize,
    expires: UnixMillis,
}
impl Body {
    fn discard(&mut self) {
        self.retained = false;
        self.events = Vec::new();
        self.bytes = 0;
    }
}
impl ResultCache {
    pub(super) fn new(expires: UnixMillis, delivery_changed: Arc<Notify>) -> Arc<Self> {
        Arc::new_cyclic(|weak: &std::sync::Weak<Self>| {
            let weak = weak.clone();
            Self {
                body: Mutex::new(Body {
                    retained: true,
                    events: Vec::new(),
                    bytes: 0,
                    expires,
                }),
                cancellation: Cancellation::with_cleanup(move || {
                    if let Some(cache) = weak.upgrade() {
                        // Poisoned bodies cannot be served; still release their allocation.
                        let mut body = match cache.body.lock() {
                            Ok(body) => body,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        body.discard();
                        drop(body);
                        cache.delivery_changed.notify_waiters();
                        cache.changed.notify_waiters();
                    }
                }),
                changed: Arc::new(Notify::new()),
                delivery_changed,
            }
        })
    }
    pub(crate) fn cancellation(&self) -> Cancellation {
        self.cancellation.clone()
    }
    pub(crate) fn retained(&self) -> bool {
        !self.cancellation.is_cancelled() && self.body.lock().is_ok_and(|body| body.retained)
    }
    pub(crate) fn retained_at(&self, now: UnixMillis) -> bool {
        let retained = !self.cancellation.is_cancelled()
            && self
                .body
                .lock()
                .is_ok_and(|body| body.retained && now < body.expires);
        if !retained {
            self.cancel();
        }
        retained
    }
    pub(crate) fn set_deadline(&self, expires: UnixMillis) -> bool {
        let Ok(mut body) = self.body.lock() else {
            return false;
        };
        if !body.retained || self.cancellation.is_cancelled() {
            return false;
        }
        if body.expires != expires {
            body.expires = expires;
            self.changed.notify_waiters();
        }
        true
    }
    pub(super) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Body>, NodeStoreError> {
        self.body.lock().map_err(|_| NodeStoreError::WriterPoisoned)
    }
    pub(super) fn bytes(&self) -> usize {
        self.body.lock().map_or(usize::MAX, |body| body.bytes)
    }
    pub(super) fn cancel(&self) {
        self.cancellation.cancel();
    }

    /// A weak timer never owns the node writer, service, body or execution across
    /// a wait. Cache drop wakes it; deadline changes are installed by the writer.
    pub(super) fn monitor(
        self: &Arc<Self>,
        context: Arc<commonware_runtime::tokio::Context>,
        disconnected: Option<Cancellation>,
    ) {
        let weak = Arc::downgrade(self);
        let changed = self.changed.clone();
        let cancellation = self.cancellation.clone();
        tokio::spawn(async move {
            let closed = async {
                match disconnected {
                    Some(signal) => signal.cancelled().await,
                    None => std::future::pending().await,
                }
            };
            tokio::pin!(closed);
            loop {
                let notified = changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let now = UnixMillis::from(context.current());
                let expires = {
                    let Some(cache) = weak.upgrade() else {
                        return;
                    };
                    match cache.body.lock() {
                        Ok(body) if body.retained && now < body.expires => Some(body.expires),
                        Ok(mut body) => {
                            body.discard();
                            None
                        }
                        Err(_) => None,
                    }
                };
                let Some(expires) = expires else {
                    cancellation.cancel();
                    return;
                };
                let expiry = context.sleep_until(SystemTime::from(expires));
                tokio::select! {
                    () = cancellation.cancelled() => return,
                    () = &mut closed => { cancellation.cancel(); return; }
                    () = notified => {},
                    () = expiry => {},
                }
            }
        });
    }
}
impl Drop for ResultCache {
    fn drop(&mut self) {
        self.changed.notify_waiters();
        self.delivery_changed.notify_waiters();
    }
}

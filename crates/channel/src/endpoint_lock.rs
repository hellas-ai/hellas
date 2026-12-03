//! Async endpoint ownership with fail-closed panic handling.

use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};

use tokio::sync::{Mutex, MutexGuard, Notify, OwnedMutexGuard};

/// The endpoint, and the one notification its waiters park on.
#[derive(Debug)]
pub struct EndpointLock<T> {
    state: Arc<Mutex<State<T>>>,
    changed: Arc<Notify>,
}

#[derive(Debug)]
struct State<T> {
    value: T,
    failed: bool,
}

/// Wakes every waiter on the endpoint when dropped. A method that changes
/// what waiters check takes one first, so the wake follows its success,
/// error, cancellation and panic alike.
#[must_use]
pub struct ChangeNotification(Arc<Notify>);

impl Drop for ChangeNotification {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

#[allow(clippy::result_unit_err)]
impl<T> EndpointLock<T> {
    pub fn new(value: T) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                value,
                failed: false,
            })),
            changed: Arc::new(Notify::new()),
        }
    }

    /// What waiters park on. Create the `Notified` before checking state.
    pub fn changed(&self) -> &Arc<Notify> {
        &self.changed
    }

    pub fn announce(&self) -> ChangeNotification {
        ChangeNotification(self.changed.clone())
    }

    /// Borrow only to release resources after users have stopped, even after panic.
    /// This does not clear poison or authorize recovery of cached state.
    pub async fn lock_for_shutdown(&self) -> EndpointGuard<'_, T> {
        EndpointGuard(self.state.lock().await, &self.changed)
    }

    pub async fn lock(&self) -> Result<EndpointGuard<'_, T>, ()> {
        let held = self.state.lock().await;
        if held.failed {
            return Err(());
        }
        Ok(EndpointGuard(held, &self.changed))
    }

    pub async fn lock_owned(&self) -> Result<OwnedEndpointGuard<T>, ()> {
        let held = self.state.clone().lock_owned().await;
        if held.failed {
            return Err(());
        }
        Ok(OwnedEndpointGuard(held, self.changed.clone()))
    }
}

/// A panic under the lock poisons it before another task can enter, and
/// wakes the waiters so that they see the poison instead of parking on.
fn release<T>(state: &mut State<T>, changed: &Notify) {
    if std::thread::panicking() {
        state.failed = true;
        changed.notify_waiters();
    }
}

pub struct OwnedEndpointGuard<T>(OwnedMutexGuard<State<T>>, Arc<Notify>);
impl<T> Deref for OwnedEndpointGuard<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0.value
    }
}
impl<T> DerefMut for OwnedEndpointGuard<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0.value
    }
}
impl<T> Drop for OwnedEndpointGuard<T> {
    fn drop(&mut self) {
        release(&mut self.0, &self.1);
    }
}

pub struct EndpointGuard<'a, T>(MutexGuard<'a, State<T>>, &'a Notify);

impl<T> Deref for EndpointGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0.value
    }
}

impl<T> DerefMut for EndpointGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0.value
    }
}

impl<T> Drop for EndpointGuard<'_, T> {
    fn drop(&mut self) {
        release(&mut self.0, self.1);
    }
}

//! A writer stages a private copy. Readers see only committed states.
use super::{Storage, Transaction};
use std::convert::Infallible;
use tokio::sync::{Mutex, MutexGuard};

#[derive(Default)]
pub struct Memory<T> {
    state: Mutex<T>,
    writer: Mutex<()>,
}

pub struct Write<'a, T> {
    _guard: MutexGuard<'a, ()>,
    state: &'a Mutex<T>,
    pub staged: T,
}

impl<T: Clone + Send> Storage for Memory<T> {
    type Error = Infallible;
    type Read<'a>
        = T
    where
        T: 'a;
    type Write<'a>
        = Write<'a, T>
    where
        T: 'a;

    async fn read(&self) -> Result<T, Infallible> {
        Ok(self.state.lock().await.clone())
    }

    async fn write(&self) -> Result<Write<'_, T>, Infallible> {
        Ok(Write {
            _guard: self.writer.lock().await,
            state: &self.state,
            staged: self.read().await?,
        })
    }
}

impl<T: Send> Transaction for Write<'_, T> {
    type Error = Infallible;

    async fn commit(self) -> Result<(), Infallible> {
        *self.state.lock().await = self.staged;
        Ok(())
    }

    async fn rollback(self) -> Result<(), Infallible> {
        Ok(())
    }
}

/// Exercise the same domain write and visibility probe on every backend.
#[macro_export]
macro_rules! check_transactions {
    ($db:expr, |$tx:ident| $write:expr, |$read:ident| $visible:expr) => {{
        use $crate::{Storage as _, Transaction as _};
        let db = &$db;
        let visible = async || {
            let mut $read = db.read().await.unwrap();
            $visible
        };
        assert!(!visible().await);
        let mut $tx = db.write().await.unwrap();
        $write;
        assert!(!visible().await);
        $tx.rollback().await.unwrap();
        assert!(!visible().await);
        let mut $tx = db.write().await.unwrap();
        $write;
        drop($tx);
        assert!(!visible().await);
        let mut $tx = db.write().await.unwrap();
        $write;
        let mut $read = db.read().await.unwrap();
        $tx.commit().await.unwrap();
        assert!(!$visible, "a read handle keeps the state it was opened on");
        drop($read);
        assert!(visible().await);
    }};
}

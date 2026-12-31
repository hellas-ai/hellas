//! Database owners define operations on these handles. A write operation
//! must stand alone so a backend can submit all writes in one batch.

#[cfg(feature = "home")]
pub mod home;
#[cfg(feature = "test-support")]
pub mod memory;
#[cfg(feature = "sqlite")]
pub mod sqlite;

#[cfg(not(target_arch = "wasm32"))]
pub use std::marker::{Send as MaybeSend, Sync as MaybeSync};

#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}
#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

pub trait Storage: MaybeSend + MaybeSync {
    type Error;
    type Read<'a>: MaybeSend
    where
        Self: 'a;
    type Write<'a>: Transaction<Error = Self::Error> + MaybeSend
    where
        Self: 'a;

    /// Every query on one read handle sees the state committed when it was opened.
    fn read(&self) -> impl Future<Output = Result<Self::Read<'_>, Self::Error>> + MaybeSend;
    fn write(&self) -> impl Future<Output = Result<Self::Write<'_>, Self::Error>> + MaybeSend;
}

/// Dropping an unfinished transaction rolls back its writes.
pub trait Transaction {
    type Error;
    fn commit(self) -> impl Future<Output = Result<(), Self::Error>> + MaybeSend;
    fn rollback(self) -> impl Future<Output = Result<(), Self::Error>> + MaybeSend;
}

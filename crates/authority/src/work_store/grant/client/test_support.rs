//! Delay a grant client between its commit and its caller hearing of it.
use super::*;
use futures::future::BoxFuture;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

type Hook = Arc<dyn Fn(&JobBook<GrantFunding>) -> BoxFuture<'static, ()> + Send + Sync>;
static HOOKS: Mutex<BTreeMap<PathBuf, Hook>> = Mutex::new(BTreeMap::new());

/// Runs after each commit under `home`, with the book just saved, until dropped.
pub struct CommitHook(PathBuf);
impl CommitHook {
    pub fn new(
        home: &Path,
        hook: impl Fn(&JobBook<GrantFunding>) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    ) -> Self {
        let previous = HOOKS.lock().unwrap().insert(home.into(), Arc::new(hook));
        assert!(previous.is_none(), "commit hook already installed");
        Self(home.into())
    }
}
impl Drop for CommitHook {
    fn drop(&mut self) {
        HOOKS.lock().unwrap().remove(&self.0);
    }
}
pub(super) async fn after_commit(home: &Path, book: &JobBook<GrantFunding>) {
    let hook = HOOKS.lock().unwrap().get(home).cloned();
    if let Some(hook) = hook {
        hook(book).await;
    }
}

use futures::StreamExt;
use hellas_auth::Digest;
use hellas_rpc::ContentRef;
use hellas_store::content::*;

fn name(value: &str) -> PinName {
    PinName::new(value.into()).unwrap()
}
fn at(pin: &str, path: &str) -> Path {
    Path::new(name(pin), path.into()).unwrap()
}
fn job(channel: u8, id: u8) -> JobId {
    JobId {
        channel: Digest::from_bytes([channel; 32]),
        id: Digest::from_bytes([id; 32]),
    }
}
async fn put(store: &MemoryStore, pin: &str, bytes: &[u8], policy: PinPolicy) -> ContentRef {
    let object = ContentRef::for_bytes(bytes);
    let mut session = store
        .upload(
            &Scope::Owner,
            object,
            Some(PinTarget {
                name: name(pin),
                policy,
            }),
        )
        .await
        .unwrap();
    if !session.complete() {
        let chunks = hellas_xet::chunk(bytes);
        session.declare(&chunks, true).await.unwrap();
        let mut offset = 0;
        for chunk in chunks {
            let end = offset + chunk.data_len as usize;
            session.accept_chunk(&bytes[offset..end]).await.unwrap();
            offset = end;
        }
    }
    assert!(session.complete());
    object
}
async fn remove(store: &MemoryStore, pin: &str) {
    let value = store
        .pins(&Scope::Owner, pin, Cursor::default())
        .await
        .unwrap()
        .pins
        .into_iter()
        .find(|(n, _)| n.as_str() == pin)
        .unwrap()
        .1;
    store
        .set_pin(&Scope::Owner, &name(pin), Some(&value), None)
        .await
        .unwrap();
}
async fn read(
    store: &MemoryStore,
    scope: &Scope,
    path: Path,
    range: std::ops::Range<u64>,
) -> Vec<u8> {
    let mut stream = store.read(scope, &path, range).await.unwrap();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.bytes.next().await {
        bytes.extend_from_slice(&chunk.unwrap());
    }
    bytes
}

#[tokio::test]
async fn a_resolved_tree_with_absent_leaves_does_not_bypass_ram_admission() {
    let pool = Reservations::ram(1024);
    let store = MemoryStore::new(pool.clone());
    let leaf = ContentRef::for_bytes(&vec![7; 2000]);
    let tree = Tree::new(vec![("weights".into(), Target::Object(leaf))]).unwrap();
    let tree_object = put(&store, "metadata", &tree.bytes(), PinPolicy::Owner).await;
    store
        .set_pin(
            &Scope::Owner,
            &name("declared"),
            None,
            Some(PinValue {
                target: Target::Tree(tree_object),
                policy: PinPolicy::Jobs,
                expires: None,
            }),
        )
        .await
        .unwrap();
    assert!(matches!(
        store.open_work(job(1, 1), vec![leaf], leaf.bytes()).await,
        Err(Error::Capacity)
    ));
    assert_eq!(pool.held(), tree_object.bytes());
}

#[tokio::test]
async fn loss_of_a_readable_pin_rechecks_reservation_before_accepting_payload() {
    let pool = Reservations::ram(300);
    let store = MemoryStore::new(pool.clone());
    let object = put(&store, "held", &vec![8; 256], PinPolicy::Jobs).await;
    let scope = store.open_work(job(1, 1), vec![object], 256).await.unwrap();
    assert_eq!(pool.held(), 256);
    remove(&store, "held").await;
    assert!(matches!(
        store.upload(&scope, object, None).await,
        Err(Error::Capacity)
    ));
    assert_eq!(pool.held(), 256);
}

#[tokio::test]
async fn acceptance_transfers_staging_charge_to_live_ram_without_losing_bytes() {
    let pool = Reservations::ram(1000);
    let store = MemoryStore::new(pool.clone());
    let bytes = vec![9; 512];
    let object = ContentRef::for_bytes(&bytes);
    let scope = store.open_work(job(1, 1), vec![object], 512).await.unwrap();
    let mut session = store.upload(&scope, object, None).await.unwrap();
    session
        .declare(&hellas_xet::chunk(&bytes), true)
        .await
        .unwrap();
    session.accept_chunk(&bytes).await.unwrap();
    drop(session);
    assert!(matches!(
        store
            .open_work(job(2, 1), vec![ContentRef::for_bytes(&vec![1; 600])], 600)
            .await,
        Err(Error::Capacity)
    ));
    store.accept_work(&scope).await.unwrap();
    assert_eq!(pool.held(), 0);
    store
        .open_work(job(2, 1), vec![ContentRef::for_bytes(&vec![1; 600])], 600)
        .await
        .unwrap();
    store.end_work(&scope).await.unwrap();
}

#[tokio::test]
async fn retained_reads_keep_their_ram_charge_until_drop() {
    // One transient chunk descriptor coexists with the reserved payload.
    let pool = Reservations::ram(512 + std::mem::size_of::<hellas_xet::Chunk>() as u64);
    let store = MemoryStore::new(pool.clone());
    let object = put(&store, "read", &vec![5; 512], PinPolicy::Public).await;
    let mut read = store
        .read(&Scope::Public, &at("read", ""), 0..512)
        .await
        .unwrap();
    let held = read.bytes.next().await.unwrap().unwrap();
    drop(read);
    remove(&store, "read").await;
    store.collect(&Scope::Owner).await.unwrap();
    assert_eq!(pool.held(), 512);
    assert!(matches!(
        store.open_work(job(1, 1), vec![object], 512).await,
        Err(Error::Capacity)
    ));
    drop(held);
    assert_eq!(pool.held(), 0);
}

#[tokio::test]
async fn globally_pinning_a_private_copy_cannot_reuse_its_ram_for_another_object() {
    let descriptor = std::mem::size_of::<hellas_xet::Chunk>();
    // Each missing object must exceed the transient descriptor headroom.
    let payload = descriptor + 1;
    let pool = Reservations::ram((3 * payload + descriptor) as u64);
    let store = MemoryStore::new(pool.clone());
    let a = put(&store, "a", &vec![b'a'; payload], PinPolicy::Owner).await;
    let b = put(&store, "b", &vec![b'b'; payload], PinPolicy::Jobs).await;
    let scope = store
        .open_work(job(1, 2), vec![a, b], a.bytes() + b.bytes())
        .await
        .unwrap();
    let mut session = store.upload(&scope, a, None).await.unwrap();
    session
        .declare(&hellas_xet::chunk(&vec![b'a'; payload]), true)
        .await
        .unwrap();
    session.accept_chunk(&vec![b'a'; payload]).await.unwrap();
    let old = store
        .pins(&Scope::Owner, "a", Cursor::default())
        .await
        .unwrap()
        .pins
        .remove(0)
        .1;
    let new = PinValue {
        policy: PinPolicy::Jobs,
        ..old.clone()
    };
    store
        .set_pin(&Scope::Owner, &name("a"), Some(&old), Some(new))
        .await
        .unwrap();
    remove(&store, "b").await;
    assert!(matches!(
        store.upload(&scope, b, None).await,
        Err(Error::Capacity)
    ));
    assert_eq!(pool.held(), 3 * a.bytes());
    store.end_work(&scope).await.unwrap();
    drop(session);
    assert_eq!(pool.held(), a.bytes() + b.bytes());
}

#[tokio::test]
async fn a_tree_grant_reads_a_nested_file_by_its_content_id() {
    let store = MemoryStore::new(Reservations::ram(1 << 20));
    let file = put(&store, "private", b"leaf bytes", PinPolicy::Owner).await;
    let inner = Tree::new(vec![("leaf".into(), Target::Object(file))]).unwrap();
    let inner = put(&store, "directory", &inner.bytes(), PinPolicy::Owner).await;
    let tree = Tree::new(vec![("child".into(), Target::Tree(inner))]).unwrap();
    let bytes = tree.bytes();
    let root = ContentRef::for_bytes(&bytes);
    let pin = PinName::object(root.id());
    put(&store, pin.as_str(), &bytes, PinPolicy::Granted).await;
    let current = owner_pin(&store, &pin).await.unwrap().unwrap();
    store
        .set_pin(
            &Scope::Owner,
            &pin,
            Some(&current),
            Some(PinValue {
                target: Target::Tree(root),
                ..current.clone()
            }),
        )
        .await
        .unwrap();
    let scope = Scope::grant([root.id()]);
    assert_eq!(
        store
            .stat(&scope, &Path::object(inner.id()))
            .await
            .unwrap()
            .unwrap()
            .target,
        Target::Tree(inner)
    );
    let leaf = Path::new(PinName::object(inner.id()), "leaf".into()).unwrap();
    assert_eq!(read(&store, &scope, leaf, 0..4).await, b"leaf");
    assert_eq!(
        read(&store, &scope, Path::object(file.id()), 0..4).await,
        b"leaf"
    );
}

#[tokio::test]
async fn a_model_grant_refuses_an_existing_object_absent_from_the_descriptor() {
    use hellas_rpc::protocol::invocation::compute::{Model, NamedAsset};
    let store = MemoryStore::new(Reservations::ram(1 << 20));
    let allowed = put(&store, "weights", b"model weights", PinPolicy::Owner).await;
    let other = put(&store, "other", b"other weights", PinPolicy::Public).await;
    let model = Model::new(vec![NamedAsset {
        name: "weights".into(),
        object: allowed,
    }])
    .unwrap();
    let bytes = model.canonical_bytes().unwrap();
    let root = model.content_id().unwrap();
    put(
        &store,
        PinName::object(root).as_str(),
        &bytes,
        PinPolicy::Granted,
    )
    .await;
    let scope = Scope::grant([root]);
    let path = Path::object(other.id());
    assert!(store.stat(&scope, &path).await.unwrap().is_none());
    assert!(matches!(
        store.read(&scope, &path, 0..1).await,
        Err(Error::Missing)
    ));
}

#[tokio::test]
async fn a_public_watcher_never_learns_what_a_private_pin_holds() {
    let store = MemoryStore::new(Reservations::ram(1_000_000));
    let shown = put(&store, "shown", b"shown", PinPolicy::Owner).await;
    let hidden = put(&store, "hidden", b"hidden", PinPolicy::Owner).await;
    let from = store
        .pins(&Scope::Public, "", Cursor::default())
        .await
        .unwrap()
        .cursor;
    let mut watch = store.watch(&Scope::Public, "", from).await.unwrap();
    let value = |object, policy| PinValue {
        target: Target::Object(object),
        policy,
        expires: None,
    };
    let set = async |pin: &str, old: Option<&PinValue>, new: &PinValue| {
        store
            .set_pin(&Scope::Owner, &name(pin), old, Some(new.clone()))
            .await
            .unwrap();
    };
    let private = value(hidden, PinPolicy::Owner);
    set("private", None, &private).await;
    assert!(futures::poll!(watch.next()).is_pending());
    let public = value(shown, PinPolicy::Public);
    set("public", None, &public).await;
    assert!(matches!(
        watch.next().await.unwrap().unwrap(),
        PinEvent::Set { name, value, .. }
            if name.as_str() == "public" && value.as_ref() == Some(&public)
    ));
    // Withdrawing it says only that the view changed, not to what.
    set("public", Some(&public), &private).await;
    assert!(matches!(
        watch.next().await.unwrap().unwrap(),
        PinEvent::Resync { .. }
    ));
}

use super::*;

fn one_record(m: u8) -> Records {
    let (h, u, i) = (XetHash::from_bytes([m; 32]), u64::from(m), i128::from(m));
    let id = FileIdentity {
        dev: u,
        ino: u + 1,
        size: u + 2,
        mtime_ns: i + 3,
        ctime_ns: i + 4,
    };
    let val = Indexed {
        id: h,
        chunks: vec![Chunk::new(h, u + 5)],
        len: u + 5,
    };
    Records {
        entries: Mutex::new(HashMap::from([(id, val)])),
    }
}

#[cfg(unix)]
#[test]
fn private_persisted_index_skips_rehashing_after_restart() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let path = directory.path().join("weights");
    let index = directory.path().join("index");
    std::fs::write(&path, b"unchanged model weights").expect("write content");
    let records = Records::default();
    let ram = crate::content::Reservations::ram(crate::STREAM_BUFFER as u64);
    let indexed = records
        .index_file(&path, &ram, false)
        .expect("initial hash");
    records.save(&index).expect("save private index");
    drop(records);

    let restarted = Records::default();
    assert_eq!(restarted.load(&index), 1);
    let before = crate::HASH_CALLS.with(std::cell::Cell::get);
    let remembered = restarted
        .index_file(&path, &ram, false)
        .expect("index after restart");
    assert_eq!(remembered.id, indexed.id);
    assert_eq!(remembered.chunks, indexed.chunks);
    assert_eq!(remembered.len, indexed.len);
    assert_eq!(
        crate::HASH_CALLS.with(std::cell::Cell::get),
        before,
        "private fast-resume must not hash file bytes again"
    );
}

#[cfg(unix)]
#[test]
fn persisted_index_rejects_public_modes_symlinks_and_writable_parents() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let directory = tempfile::tempdir().expect("fixture directory");
    let parent = directory.path().join("state");
    let index = parent.join("index");
    one_record(1).save(&index).expect("save private index");
    assert_eq!(Records::default().load(&index), 1);
    for mode in [0o640, 0o660, 0o604, 0o606] {
        std::fs::set_permissions(&index, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(Records::default().load(&index), 0, "accepted mode {mode:o}");
    }
    std::fs::set_permissions(&index, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = parent.join("linked-index");
    symlink(&index, &link).unwrap();
    assert_eq!(Records::default().load(&link), 0, "followed index symlink");
    let linked_parent = directory.path().join("linked-state");
    symlink(&parent, &linked_parent).unwrap();
    assert_eq!(
        Records::default().load(&linked_parent.join("index")),
        0,
        "followed parent symlink"
    );
    for mode in [0o770, 0o707] {
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            Records::default().load(&index),
            0,
            "accepted parent mode {mode:o}"
        );
    }
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        Records::default().load(&index),
        1,
        "a non-writable parent may be readable"
    );
}

#[test]
fn oversized_persisted_index_is_rejected_without_reading_its_body() {
    let directory = tempfile::tempdir().unwrap();
    let file = hellas_private::private_tempfile(directory.path(), "oversized-index", ".bin")
        .expect("create private sparse oversized index");
    file.as_file()
        .set_len(
            u64::try_from(MAX_FASTRESUME_INDEX_BYTES)
                .unwrap()
                .saturating_add(1),
        )
        .expect("size sparse oversized index");

    assert_eq!(Records::default().load(file.path()), 0);
}

#[cfg(unix)]
#[test]
fn special_file_index_is_rejected_without_blocking() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("fifo-index.bin");
    let status = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .expect("mkfifo");
    assert!(status.success(), "the fixture needs a FIFO");

    let (sender, receiver) = std::sync::mpsc::channel();
    let thread_path = path.clone();
    std::thread::spawn(move || {
        let _ = sender.send(Records::default().load(&thread_path));
    });
    assert_eq!(
        receiver
            .recv()
            .expect("fastresume load blocked while opening a FIFO"),
        0
    );
}

#[test]
fn excessive_record_count_is_rejected_before_allocation() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(
        &u64::try_from(MAX_FASTRESUME_RECORDS)
            .unwrap()
            .saturating_add(1)
            .to_le_bytes(),
    );
    let checksum = sha2::Sha256::digest(&bytes);
    bytes.extend_from_slice(&checksum);

    assert!(parse(&bytes).is_none());
}

#[cfg(unix)]
#[test]
fn save_does_not_follow_the_legacy_fixed_temporary_symlink() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("legacy-temporary-symlink.bin");
    let victim = directory.path().join("fastresume-victim");
    let legacy_temporary = path.with_extension("fastresume.tmp");
    std::fs::write(&victim, b"operator data").expect("create victim");
    symlink(&victim, &legacy_temporary).expect("plant legacy temporary symlink");

    assert_eq!(one_record(1).save(&path).expect("save fastresume"), 1);
    assert_eq!(
        std::fs::read(&victim).expect("read victim"),
        b"operator data"
    );
    assert!(
        std::fs::symlink_metadata(&legacy_temporary)
            .expect("legacy temporary remains")
            .file_type()
            .is_symlink()
    );
    assert_eq!(Records::default().load(&path), 1);
}

#[test]
fn concurrent_saves_publish_only_complete_parseable_indexes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("concurrent-publication.bin");
    let parent = directory.path();
    one_record(1).save(&path).expect("seed complete index");

    let publishers = 12;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(publishers + 1));
    let mut threads = Vec::new();
    for marker in 2..=u8::try_from(publishers + 1).unwrap() {
        let path = path.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            one_record(marker).save(&path)
        }));
    }
    barrier.wait();
    for thread in threads {
        assert_eq!(thread.join().expect("publisher thread").expect("save"), 1);
        let bytes = std::fs::read(&path).expect("read published index");
        assert_eq!(parse(&bytes).unwrap().len(), 1);
    }
    assert_eq!(
        Records::default().load(&path),
        usize::from(FileIdentity::REMEMBERS)
    );

    let final_name = path.file_name().expect("final file name").to_string_lossy();
    let temporary_prefix = format!(".{final_name}.");
    assert!(
        std::fs::read_dir(parent)
            .expect("read fixture parent")
            .filter_map(Result::ok)
            .all(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                !name.starts_with(&temporary_prefix) || !name.ends_with(".fastresume.tmp")
            }),
        "successful publication must clean every unique temporary"
    );
}

#[cfg(unix)]
#[test]
fn save_durably_creates_a_private_parent() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let existing_parent = directory.path().join("missing-parent");
    std::fs::create_dir(&existing_parent).expect("create existing parent");
    std::fs::set_permissions(&existing_parent, std::fs::Permissions::from_mode(0o755))
        .expect("make existing parent permissive");
    let missing_parent = existing_parent.join("new").join("state");
    let path = missing_parent.join("content-index.bin");

    assert_eq!(one_record(1).save(&path).expect("save index"), 1);

    assert!(path.is_file());
    assert_eq!(
        std::fs::metadata(&missing_parent)
            .expect("leaf parent metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(existing_parent.join("new"))
            .expect("intermediate parent metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&existing_parent)
            .expect("existing parent metadata")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}

#[test]
fn save_rejects_parent_components_before_creating_directories() {
    let directory = tempfile::tempdir().unwrap();
    let existing_parent = directory.path().join("parent-component");
    std::fs::create_dir(&existing_parent).expect("create existing parent");
    let unrelated = existing_parent.join("must-not-be-created");
    let path = unrelated.join("..").join("content-index.bin");

    let error = one_record(1)
        .save(&path)
        .expect_err("parent components must be refused before mutation");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!unrelated.exists());
    assert!(!existing_parent.join("content-index.bin").exists());
}

#[test]
fn explicit_lower_index_reuses_verified_identity_and_refuses_debris() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("weights");
    std::fs::write(&path, b"weights one").unwrap();
    let records = Records::default();
    let ram = crate::content::Reservations::ram(32 << 20);
    crate::HASH_CALLS.with(|calls| calls.set(0));
    let original = records.index_file(&path, &ram, false).unwrap();
    assert_eq!(original.id, hellas_xet::XetHash::hash(b"weights one"));
    assert_eq!(records.index_file(&path, &ram, false).unwrap(), original);
    crate::HASH_CALLS
        .with(|calls| assert_eq!(calls.get(), if FileIdentity::REMEMBERS { 1 } else { 2 }));
    let replacement = root.path().join("replacement");
    std::fs::write(&replacement, b"weights two").unwrap();
    std::fs::rename(replacement, &path).unwrap();
    let changed = records.index_file(&path, &ram, false).unwrap();
    assert_eq!(changed.id, hellas_xet::XetHash::hash(b"weights two"));
    assert_ne!(changed.id, original.id);
    let debris = root.path().join("weights.lock");
    std::fs::write(&debris, b"lock bytes").unwrap();
    assert!(records.index_file(&debris, &ram, false).is_err());
    assert!(records.get(&std::fs::metadata(&debris).unwrap()).is_none());
    assert_eq!(ram.held(), 0);
}

#[cfg(unix)]
#[test]
fn checksummed_v2_reuses_only_verified_records() {
    use crate::content::{IndexMode::Require, Reservations};
    let dir = tempfile::tempdir().unwrap();
    let [a, b, index] = ["a", "b", "index"].map(|name| dir.path().join(name));
    std::fs::write(&a, b"indexed").unwrap();
    std::fs::write(&b, b"unverified").unwrap();
    let ram = Reservations::ram(crate::STREAM_BUFFER as u64);
    let records = Records::default();
    let indexed = records.index_file(&a, &ram, false).unwrap();
    let overhead = FASTRESUME_HEADER_BYTES + FASTRESUME_CHECKSUM_BYTES;
    let cap = overhead + verified_record_bytes(&indexed).unwrap();
    assert_eq!(records.save_with_limits(&index, 1, cap - 1).unwrap(), 0);
    assert_eq!(records.save_with_limits(&index, 1, cap).unwrap(), 1);

    let mut bytes = std::fs::read(&index).unwrap();
    assert_eq!(bytes.len(), cap);
    assert_eq!(bytes[8..12], 2_u32.to_le_bytes());

    let mut v1 = bytes[..cap - FASTRESUME_CHECKSUM_BYTES].to_vec();
    v1[8..12].copy_from_slice(&1_u32.to_le_bytes());
    assert!(parse(&v1).is_none());
    v1.extend_from_slice(&sha2::Sha256::digest(&v1));
    std::fs::write(&index, v1).unwrap();
    assert_eq!(Records::default().load(&index), 0);

    // Older v2 writers included the optional list even when it was empty.
    for count in [0_u64, 1] {
        bytes.truncate(cap - FASTRESUME_CHECKSUM_BYTES);
        bytes.extend_from_slice(&count.to_le_bytes());
        if count == 1 {
            let identity = FileIdentity::of(&std::fs::metadata(&b).unwrap());
            write_identity(&mut bytes, identity);
        }
        bytes.extend_from_slice(&sha2::Sha256::digest(&bytes));
        std::fs::write(&index, &bytes).unwrap();
        let reopened = Records::default();
        assert_eq!(reopened.load(&index), 1);
        let (known, _) = reopened.index_entry(&a, Require, &ram, false).unwrap();
        assert_eq!(known, indexed);
        assert!(reopened.index_entry(&b, Require, &ram, false).is_err());
    }

    bytes[FASTRESUME_HEADER_BYTES] ^= 1;
    std::fs::write(&index, bytes).unwrap();
    assert_eq!(Records::default().load(&index), 0);
}

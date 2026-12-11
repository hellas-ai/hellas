use std::process::Command;

#[test]
fn identity_init_creates_the_device_identity_and_principal_key_in_a_relative_home() {
    let directory = tempfile::tempdir().unwrap();
    let run = |arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hellas"))
            .current_dir(directory.path())
            .args(arguments)
            .output()
            .unwrap()
    };
    let output = run(&["--home", ".", "identity", "init"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(directory.path().join("identity").is_file());
    let key = std::fs::read(directory.path().join("principal.key")).unwrap();
    hellas_kernel::SoftPasskey::from_secret_scalar(key.try_into().unwrap()).unwrap();
}

#[test]
fn home_flag_overrides_os_home() {
    let root = tempfile::tempdir().unwrap();
    let from_home = root.path().join("os-home");
    let explicit = root.path().join("explicit-home");
    std::fs::create_dir(&from_home).unwrap();
    let run = |home: Option<&std::path::Path>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hellas"));
        command.env("HOME", &from_home);
        if let Some(home) = home {
            command.arg("--home").arg(home);
        }
        let output = command.args(["identity", "init"]).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(Some(&explicit));
    assert!(explicit.join("identity").is_file());
    assert!(!from_home.join(".hellas/identity").exists());

    run(None);
    assert!(from_home.join(".hellas/identity").is_file());
}

#[test]
fn an_identity_file_outside_the_home_is_loaded_and_never_created() {
    let root = tempfile::tempdir().unwrap();
    let owner = root.path().join("owner");
    let runner = root.path().join("runner");
    let run = |home: &std::path::Path, extra: &[&std::ffi::OsStr], arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hellas"))
            .arg("--home")
            .arg(home)
            .args(extra)
            .args(arguments)
            .output()
            .unwrap()
    };
    assert!(run(&owner, &[], &["identity", "init"]).status.success());
    let identity = owner.join("identity");
    let passkey = owner.join("principal.key");
    let contact = |home: &std::path::Path, identity: &std::path::Path| {
        let output = run(
            home,
            &[
                "--identity".as_ref(),
                identity.as_os_str(),
                "--passkey".as_ref(),
                passkey.as_os_str(),
            ],
            &["contact", "--name", "ci"],
        );
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let decode = |line: &str| {
        let contact = hellas_sdk::contact::Contact::decode(line.trim()).unwrap();
        (contact.card.principal(), contact.holder)
    };
    let (ok, home_contact, stderr) = contact(&owner, &identity);
    assert!(ok, "{stderr}");
    let (ok, runner_contact, stderr) = contact(&runner, &identity);
    assert!(ok, "{stderr}");
    assert!(decode(&home_contact) == decode(&runner_contact));
    assert!(!runner.join("identity").exists());

    let missing = root.path().join("missing");
    let (ok, _, stderr) = contact(&runner, &missing);
    assert!(!ok && stderr.contains("identity file"), "{stderr}");
    assert!(!missing.exists());
    assert!(!runner.join("identity").exists());
}

#[test]
fn secret_flags_read_stdin_once_and_refuse_a_fifo_path() {
    use std::io::Write as _;
    let home = tempfile::tempdir().unwrap();
    let run = |arguments: &[&str], stdin: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hellas"))
            .arg("--home")
            .arg(home.path())
            .args(arguments)
            .env("OTEL_SDK_DISABLED", "true")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        child.wait_with_output().unwrap()
    };
    assert!(run(&["identity", "init"], b"").status.success());
    let identity = std::fs::read(home.path().join("identity")).unwrap();
    let from_file = run(&["identity", "show-node-id"], b"");
    assert!(from_file.status.success());
    let from_stdin = run(&["--identity", "-", "identity", "show-node-id"], &identity);
    assert!(
        from_stdin.status.success(),
        "{}",
        String::from_utf8_lossy(&from_stdin.stderr)
    );
    assert_eq!(from_stdin.stdout, from_file.stdout);
    // Standard input supplies one secret; a second `-` is refused.
    let principal = std::fs::read(home.path().join("principal.key")).unwrap();
    let twice = run(
        &[
            "--passkey",
            "-",
            "--identity",
            "-",
            "identity",
            "show-node-id",
        ],
        &principal,
    );
    assert!(!twice.status.success());
    assert!(
        String::from_utf8_lossy(&twice.stderr).contains("at most once"),
        "{}",
        String::from_utf8_lossy(&twice.stderr)
    );
    #[cfg(unix)]
    {
        let fifo = home.path().join("identity.fifo");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let refused = run(
            &[
                "--identity",
                fifo.to_str().unwrap(),
                "identity",
                "show-node-id",
            ],
            b"",
        );
        assert!(!refused.status.success());
    }
}

/// Every spelling of standard input and every reader of it claims the one
/// guard: a second claim is refused before anything is read, so stdin held
/// open and never written cannot stall the command.
#[cfg(unix)]
#[test]
fn every_reader_and_spelling_of_stdin_claims_it_once_before_reading() {
    let home = tempfile::tempdir().unwrap();
    let refused_unread = |arguments: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hellas"))
            .arg("--home")
            .arg(home.path())
            .args(arguments)
            .env("OTEL_SDK_DISABLED", "true")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Held open and never written: a read would block until it closes.
        let held = child.stdin.take().unwrap();
        let (exited, exit) = std::sync::mpsc::channel();
        std::thread::spawn(move || exited.send(child.wait_with_output().unwrap()));
        let output = exit
            .recv_timeout(std::time::Duration::from_secs(60))
            .unwrap_or_else(|_| {
                panic!("{arguments:?} read standard input before refusing its second claim")
            });
        drop(held);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!output.status.success(), "{arguments:?}");
        assert!(
            stderr.contains("standard input already supplies another input"),
            "{arguments:?}: {stderr}"
        );
    };
    refused_unread(&[
        "--hf-token-file",
        "-",
        "decide",
        "--model",
        "model",
        "--access",
        "shared.access",
    ]);
    refused_unread(&[
        "--hf-token-file",
        "/dev/stdin",
        "speak",
        "--model",
        "model",
        "--access",
        "shared.access",
        "-o",
        "out.wav",
    ]);
    // Two secret flags: the first reads standard input, and another
    // spelling of it is refused rather than reopening a redirected file.
    let run = |arguments: &[&str], input: std::process::Stdio| {
        Command::new(env!("CARGO_BIN_EXE_hellas"))
            .arg("--home")
            .arg(home.path())
            .args(arguments)
            .env("OTEL_SDK_DISABLED", "true")
            .stdin(input)
            .output()
            .unwrap()
    };
    assert!(
        run(&["identity", "init"], std::process::Stdio::null())
            .status
            .success()
    );
    for spelling in ["/dev/fd/0", "/proc/self/fd/0", "/dev/stdin"] {
        let principal = std::fs::File::open(home.path().join("principal.key")).unwrap();
        let twice = run(
            &[
                "--passkey",
                "-",
                "--identity",
                spelling,
                "identity",
                "show-node-id",
            ],
            principal.into(),
        );
        let stderr = String::from_utf8_lossy(&twice.stderr);
        assert!(!twice.status.success(), "{spelling}");
        assert!(
            stderr.contains("standard input already supplies another input"),
            "{spelling}: {stderr}"
        );
    }
}

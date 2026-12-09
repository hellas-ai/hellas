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

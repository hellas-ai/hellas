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

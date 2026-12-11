use std::process::Command;

#[test]
fn upstream_logout_deletes_only_hellas_own_sign_in() {
    let root = tempfile::tempdir().unwrap();
    let logins = root.path().join("logins");
    std::fs::create_dir(&logins).unwrap();
    hellas_private::restrict_directory(&logins).unwrap();
    let config = root.path().join("gateway.toml");
    std::fs::write(
        &config,
        format!(
            "[upstreams.grok]\nurl = 'https://api.x.ai/v1'\nprefix = 'Bearer '\noauth = {{ login = 'xai', directory = '{}' }}\n",
            logins.display()
        ),
    )
    .unwrap();
    let store =
        hellas_private::SecretStore::headless_files(logins.clone(), "hellas-oauth").unwrap();
    store.set("grok", b"{}").unwrap();
    let run = |arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hellas"))
            .arg("--home")
            .arg(root.path().join("home"))
            .args(["upstreams"])
            .args(arguments)
            .arg("--config")
            .arg(&config)
            .env("OTEL_SDK_DISABLED", "true")
            .output()
            .unwrap()
    };
    // Without a client id, sign-in stops before any request.
    let login = run(&["login", "grok"]);
    assert!(!login.status.success());
    assert!(String::from_utf8_lossy(&login.stderr).contains("--client-id"));
    let missing = run(&["logout", "absent"]);
    assert!(String::from_utf8_lossy(&missing.stderr).contains("[upstreams.absent]"));
    for expected in [
        "Signed out of upstream grok.\nA node already serving it keeps its current access token until that expires (at most 24 hours after it was issued)",
        "was not signed in",
    ] {
        let output = run(&["logout", "grok"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(expected), "{stdout}");
    }
    assert!(store.get("grok").unwrap().is_none());
}

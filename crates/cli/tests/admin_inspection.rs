use hellas_auth::authority::{AuthorityInspection, InspectionQuery};
use hellas_authority::{model::grant::grant_network, test_support::Node};
use std::process::Command;

#[tokio::test]
async fn offline_inspection_needs_no_identity_and_waits_for_no_owner() {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().join("node");
    let query = directory.path().join("query.json");
    std::fs::write(
        &query,
        serde_json::to_vec(&InspectionQuery::Credentials { after: None }).unwrap(),
    )
    .unwrap();
    let world = Node::bootstrap(&home)
        .with_network(grant_network())
        .build()
        .await;
    let output = Command::new(env!("CARGO_BIN_EXE_hellas"))
        .arg("--home")
        .arg(&home)
        .args(["admin", "inspect-offline"])
        .arg(&query)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let view: AuthorityInspection = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(view.revision, world.store.state().authority().revision());
    assert!(!home.join("identity").exists());
}

use std::{path::Path, process::Command};

#[test]
fn program_reads_a_checkpoint_without_creating_an_identity() {
    let home = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../client/src/model/whisper/mini");
    let evaluator =
        hellas_client::model::evaluator(hellas_client::model::GpuDialect::Hip, "gfx1151");
    let output = Command::new(env!("CARGO_BIN_EXE_hellas"))
        .arg("--home")
        .arg(home.path())
        .arg("program")
        .arg(source)
        .args(["--backend", &evaluator])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .starts_with(&evaluator)
    );
    assert!(!home.path().join("identity").exists());
    assert!(!home.path().join("principal.key").exists());
}

#[cfg(feature = "compute")]
#[tokio::test]
#[ignore = "requires hipcc, LFM3_MODEL_DIR and LFM3_AUDIO_WAV, no GPU"]
async fn precompiled_lfm3_admits_both_chat_and_transcription() -> anyhow::Result<()> {
    use hellas_client::model::{
        AudioChatRequest, GpuDialect, ModelPackage, ModelRequest, evaluator, wav,
    };
    use hellas_rpc::protocol::invocation::Admission;

    let pair = std::env::var("LFM3_MODEL_DIR")?;
    let target = evaluator(GpuDialect::Hip, "gfx1151");
    let store = tempfile::tempdir()?;
    let status = Command::new(env!("CARGO_BIN_EXE_hellas"))
        .arg("program")
        .arg(&pair)
        .args(["--backend", &target, "--precompile"])
        .arg(store.path())
        .status()?;
    assert!(status.success());
    let admissions: Vec<Admission> =
        serde_json::from_slice(&std::fs::read(store.path().join("admissions.json"))?)?;
    let [Admission::Compute(rule)] = admissions.as_slice() else {
        anyhow::bail!("expected one shared LFM3-Audio program")
    };
    let native = hellas_executor::Native {
        stores: vec![store.path().to_owned()],
        compile: false,
    };
    native
        .check_admissions(&admissions, &[&target])
        .map_err(anyhow::Error::from_boxed)?;

    let package = ModelPackage::open(Path::new(&pair), &target).await?;
    let samples = wav::decode(&std::fs::read(std::env::var("LFM3_AUDIO_WAV")?)?)?;
    let messages = [serde_json::json!({"role":"user","content":[{"type":"audio"}]})];
    for request in [
        ModelRequest::AudioChat(AudioChatRequest {
            messages: &messages,
            waveform: Some(&samples),
            tools: &[],
            seed: 42,
            max_positions: 247,
            decode_every: 2,
        }),
        ModelRequest::Transcription {
            samples: &samples,
            language: Some("English"),
            max_new_tokens: 1024,
        },
    ] {
        let job = package.render_job(&request).await?;
        let manifest = job.environment.manifest(&target)?;
        assert_eq!(rule.program, Some(manifest.content_id()));
        assert_eq!(rule.model, manifest.model());
        assert!(admissions[0].candidate(&manifest));
    }
    Ok(())
}

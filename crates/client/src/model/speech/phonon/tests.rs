use super::*;
use catena_models::{harness, phonon};
use hellas_rpc::protocol::invocation::compute::Arg;

#[test]
fn voice_names_and_catalog_files_cannot_leave_their_directory() {
    for name in ["Easton", "Lucía-Sol", "The Snow Queen"] {
        validate_voice(name).unwrap();
    }
    for name in ["", ".", "..", "a/b", "..\\b", "a\nb", &"x".repeat(65)] {
        assert!(validate_voice(name).is_err(), "{name:?}");
    }
    let easton = r#"{"name":"Easton","filename":"voices/abc.safetensors"}"#;
    let zoey = r#"{"name":"Zoey","filename":"voices/xyz.safetensors"}"#;
    assert_eq!(catalog(&[easton, zoey].join("\n")).unwrap().len(), 2);
    for invalid in [
        r#"{"name":"Up","filename":"../abc.safetensors"}"#,
        r#"{"name":"Root","filename":"/abc.safetensors"}"#,
        r#"{"name":"Back","filename":"voices\\abc.safetensors"}"#,
        r#"{"name":"No","filename":"abc.json"}"#,
        easton,
    ] {
        assert!(catalog(&[easton, invalid].join("\n")).is_err(), "{invalid}");
    }
}

#[tokio::test]
async fn catalog_voices_are_read_as_requests_name_them() -> Result<()> {
    use crate::model::native::{Kind, Origin, Snapshot};
    use safetensors::{Dtype, tensor::TensorView};

    let root = tempfile::tempdir()?;
    let root = root.path();
    for (directory, names) in [
        ("model", phonon::MODEL_FILES.as_slice()),
        ("codec", phonon::CODEC_FILES.as_slice()),
    ] {
        std::fs::create_dir_all(root.join(directory))?;
        for name in names {
            let path = root.join(directory).join(name);
            if name.ends_with(".safetensors") {
                safetensors::serialize_to_file(
                    [("dummy", TensorView::new(Dtype::BF16, vec![1], &[0, 0])?)],
                    None,
                    &path,
                )?;
            } else {
                std::fs::write(path, b"{}")?;
            }
        }
    }
    let voices = root.join("voices");
    std::fs::create_dir_all(&voices)?;
    std::fs::write(
        voices.join(phonon::VOICE_CATALOG),
        "{\"name\":\"Easton\",\"filename\":\"one.safetensors\"}\n{\"name\":\"Zoey\",\"filename\":\"two.safetensors\"}",
    )?;
    for (file, dtype, frames) in [
        ("one.safetensors", Dtype::F32, 3),
        ("two.safetensors", Dtype::BF16, 5),
    ] {
        let data = vec![0; 512 * frames * dtype.bitsize() / 8];
        safetensors::serialize_to_file(
            [(
                "speaker_wavs",
                TensorView::new(dtype, vec![1, 512, frames], &data)?,
            )],
            None,
            &voices.join(file),
        )?;
    }
    let source = std::sync::Arc::new(
        Snapshot::open(
            Origin::Local(root.to_owned()),
            Kind::Phonon,
            Default::default(),
        )?
        .resolve(None)?,
    );
    let (env, _) = source.environment("test").await?;
    // A split local install and an assembled snapshot describe exactly the same model.
    let spec = crate::model::ModelSpec {
        model: root.join("model/model.safetensors"),
        codec: Some(root.join("codec/model.safetensors")),
        voices: Some(voices.join(phonon::VOICE_CATALOG)),
    };
    let original_id = env.model.content_id()?;
    let immutable = crate::model::ModelSpec {
        model: format!("hellas://{original_id}").into(),
        ..spec.clone()
    };
    assert!(
        immutable
            .identify()
            .await
            .unwrap_err()
            .to_string()
            .contains("already commits")
    );
    assert_eq!(spec.identify().await?, original_id);
    let files = spec.files().await?;
    assert!(files.hub.is_empty());
    assert!(files.local.contains(&voices.join("two.safetensors")));

    // Alternate filenames at acquisition keep canonical names in the model.
    let alternate = tempfile::tempdir()?;
    std::fs::copy(
        root.join("codec/config.json"),
        alternate.path().join("config.json"),
    )?;
    let codec = alternate.path().join("custom.safetensors");
    std::fs::copy(root.join("codec/model.safetensors"), &codec)?;
    let spec = crate::model::ModelSpec {
        codec: Some(codec),
        ..spec
    };
    assert_eq!(spec.identify().await?, original_id);
    std::fs::write(alternate.path().join("config.json"), br#"{"variant":2}"#)?;
    let other_codec_id = spec.identify().await?;
    assert_ne!(other_codec_id, original_id);
    let catalog_path = voices.join("custom.jsonl");
    std::fs::write(
        &catalog_path,
        r#"{"name":"Easton","filename":"one.safetensors"}"#,
    )?;
    let spec = crate::model::ModelSpec {
        voices: Some(catalog_path),
        ..spec
    };
    let other_voices_id = spec.identify().await?;
    assert_ne!(other_voices_id, other_codec_id);
    for (file, dtype, frames, bytes) in [
        ("voices/one.safetensors", Dtype::F32, 3, 3 * 512 * 4),
        ("voices/two.safetensors", Dtype::BF16, 5, 5 * 512 * 2),
    ] {
        let stored = harness::Tensors::stored(&*source, file, "speaker_wavs")?;
        assert_eq!((stored.dtype, stored.shape), (dtype, vec![1, 512, frames]));
        let tensor = harness::Tensor {
            file: file.into(),
            name: "speaker_wavs".into(),
        };
        assert!(matches!(
            crate::model::harness::Assets::asset(&*source, &tensor)?,
            Arg::Asset { name, bytes: b, .. } if name == file && b == bytes
        ));
    }
    assert!(
        harness::Tensors::stored(&*source, "voices/three.safetensors", "speaker_wavs").is_err()
    );
    Ok(())
}

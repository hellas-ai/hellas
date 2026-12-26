use super::*;
use crate::model::{GpuDialect, ModelKind, ModelPackage, ModelRequest};
use hellas_rpc::protocol::invocation::{Artifact, output::Outcome};
use std::io::Cursor;

#[tokio::test]
async fn original_mms_ranges_prepare_once_for_different_utterances() -> Result<()> {
    let root = tempfile::tempdir()?;
    write_test_checkpoint(root.path())?;
    assert_eq!(ModelKind::of(root.path())?, ModelKind::Speech);
    let object = hellas_store::content::file_content(&root.path().join("model.safetensors"))?;
    for (dialect, arch) in [(GpuDialect::Hip, "gfx1151"), (GpuDialect::Cuda, "sm_120")] {
        let model =
            ModelPackage::open(root.path(), &crate::model::evaluator(dialect, arch)).await?;
        let request = |text, voice| ModelRequest::Speech {
            text,
            voice,
            speed: 1.,
        };
        assert!(model.render_job(&request("Hello", "other")).await.is_err());
        let job = model.render_job(&request("Hello", "default")).await?;
        let other = model.render_job(&request("Goodbye", "default")).await?;
        assert_eq!(job.environment.model.assets.len(), CHECKPOINT.len());
        let weight = job
            .environment
            .model
            .assets
            .iter()
            .find(|a| a.name == "model.safetensors")
            .unwrap();
        assert_eq!(weight.object, object);
        let [setup, synth] = job.plan.calls.as_slice() else {
            panic!("expected setup then synthesis")
        };
        assert_eq!(setup.entry, tts::preparation::SETUP_ENTRY);
        assert_eq!(setup, &other.plan.calls[0]);
        assert_ne!(job.inputs, other.inputs);
        assert_eq!(setup.bind.len(), tts::bindings().len());
        assert_eq!(setup.args.len(), 492);
        assert_eq!(job.plan.outputs.len(), 2);
        assert!(setup.args.iter().all(|arg| matches!(arg, Arg::Asset { name, offset, bytes }
            if name == "model.safetensors" && *offset > 8 && *bytes > 0 && offset + bytes <= object.bytes())));
        assert_eq!(synth.entry, "tts.synthesize");
        assert_eq!(synth.args.len(), 7 + setup.bind.len());
        assert!(
            synth.args[7..]
                .iter()
                .all(|arg| matches!(arg, Arg::Slot { .. }))
        );
    }
    Ok(())
}

fn output(samples: &[f32], count: u64, status: u64) -> InvocationOutput {
    let mut waveform = vec![0u8; tts::MAX_SAMPLES * 4];
    for (slot, sample) in waveform.as_chunks_mut::<4>().0.iter_mut().zip(samples) {
        slot.copy_from_slice(&sample.to_le_bytes());
    }
    InvocationOutput {
        outcome: Outcome::Succeeded,
        metadata: hellas_rpc::JsonBytes(vec![]),
        artifacts: vec![
            Artifact::new(
                RESULT,
                "catena.bytes.v1",
                [count.to_le_bytes(), status.to_le_bytes()].concat(),
            ),
            Artifact::new(WAVEFORM, "catena.bytes.v1", waveform),
        ],
    }
}
#[test]
fn output_descriptor_is_checked_and_only_valid_samples_enter_wav() {
    let root = tempfile::tempdir().unwrap();
    write_test_checkpoint(root.path()).unwrap();
    let checkpoint = catena_models::harness::local::Checkpoint::new(root.path());
    let model = tts::Mms::open(root.path(), &checkpoint, Default::default(), false).unwrap();
    let decode = |output: &InvocationOutput| Speech::decode_mms(&model, output);
    let audio = decode(&output(&[-2., 0., 0.5, 2.], 4, 0)).unwrap();
    let encoded = audio.wav_bytes().unwrap();
    let mut wav = hound::WavReader::new(Cursor::new(encoded)).unwrap();
    assert_eq!(wav.spec().channels, 1);
    assert_eq!(wav.spec().sample_rate, 16000);
    assert_eq!(
        wav.samples::<i16>().map(Result::unwrap).collect::<Vec<_>>(),
        [-32767, 0, 16384, 32767]
    );
    for invalid in [
        output(&[], 0, 0),
        output(&[], tts::MAX_SAMPLES as u64 + 1, 0),
        output(&[0.], 1, 1),
        output(&[f32::NAN], 1, 0),
    ] {
        assert!(decode(&invalid).is_err());
    }
    let mut extra = output(&[0.], 1, 0);
    extra
        .artifacts
        .push(Artifact::new("extra", "catena.bytes.v1", vec![]));
    assert!(decode(&extra).is_err());
}

const PUBLISHED_MMS_ENG_VOCAB: &str = r#"{" ":19,"'":1,"-":14,"0":23,"1":15,"2":28,"3":11,"4":27,"5":35,"6":36,"_":30,"a":26,"b":24,"c":12,"d":5,"e":7,"f":20,"g":37,"h":6,"i":18,"j":16,"k":0,"l":21,"m":17,"n":29,"o":22,"p":13,"q":34,"r":25,"s":8,"t":33,"u":4,"v":32,"w":9,"x":31,"y":3,"z":2,"–":10}"#;

#[tokio::test]
async fn mms_rejects_out_of_vocab_characters_and_malformed_vocab() -> Result<()> {
    let req = |text| ModelRequest::Speech {
        text,
        voice: "default",
        speed: 1.,
    };
    let hip = crate::model::evaluator(GpuDialect::Hip, "gfx1151");
    let cuda = crate::model::evaluator(GpuDialect::Cuda, "sm_120");
    let root = tempfile::tempdir()?;
    write_test_checkpoint(root.path())?;

    let fixture = ModelPackage::open(root.path(), &hip).await?;
    fixture.render_job(&req("temperature 20")).await?;
    for (input, missing) in [
        ("temperature -20", "'-'"),
        ("one\ntwo", "'\\n'"),
        ("hello\n", "'\\n'"),
    ] {
        let msg = format!("{:?}", fixture.render_job(&req(input)).await.err().unwrap());
        assert!(msg.contains(missing), "{input:?}: {msg}");
    }

    // Published English MMS vocab ('-' and 0..6 and '–', no 7/8/9/'.'/'+'/'\n'/'\t').
    std::fs::write(root.path().join("vocab.json"), PUBLISHED_MMS_ENG_VOCAB)?;
    for eval in [&hip, &cuda] {
        let m = ModelPackage::open(root.path(), eval).await?;
        assert_ne!(
            m.render_job(&req("temperature -20")).await?.inputs,
            m.render_job(&req("temperature 20")).await?.inputs
        );
        for ok in ["  Hello world  ", "read 1-2", "read 1–2"] {
            m.render_job(&req(ok)).await?;
        }
        for (input, expected) in [
            ("read 19", &["'9'"][..]),
            ("read 18.99", &["'8'", "'.'", "'9'"][..]),
            ("read 7", &["'7'"][..]),
            ("read 1+2", &["'+'"][..]),
            ("one\ntwo", &["'\\n'"][..]),
            ("one\ttwo", &["'\\t'"][..]),
            ("hello, world!", &["','", "'!'"][..]),
            ("İ", &["'\\u{307}'"][..]),
            ("!@#$%^&*()~", &["and 3 more"][..]),
            ("   ", &["empty"][..]),
        ] {
            let msg = m.render_job(&req(input)).await.err().unwrap().to_string();
            assert!(expected.iter().all(|s| msg.contains(s)), "{input:?}: {msg}");
        }
    }
    for bad in [
        r#"{"":0}"#,
        r#"{"ab":0}"#,
        &PUBLISHED_MMS_ENG_VOCAB.replace(r#""z":2"#, r#""z":3"#),
    ] {
        std::fs::write(root.path().join("vocab.json"), bad)?;
        assert!(ModelPackage::open(root.path(), &hip).await.is_err());
    }
    Ok(())
}

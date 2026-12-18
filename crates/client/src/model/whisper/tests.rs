use super::*;
use crate::model::{ModelPackage, ModelRequest, ModelResponse};
use hellas_rpc::{ContentRef, JsonBytes, protocol::invocation::output::Outcome};
use std::path::Path;

fn fixture() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/model/whisper/mini"
    ))
}

#[tokio::test]
async fn jobs_bind_original_ranges_and_only_cast_float_weights() {
    let path = fixture();
    let bytes = std::fs::read(path.join("model.safetensors")).unwrap();
    let object = ContentRef::for_bytes(&bytes);
    let package = ModelPackage::open(
        path,
        &crate::model::evaluator(crate::model::GpuDialect::Hip, "gfx1151"),
    )
    .await
    .unwrap();
    let job = package
        .render_job(&ModelRequest::Transcription {
            samples: &[0.; 400],
            language: Some("en"),
            max_new_tokens: 4,
        })
        .await
        .unwrap();
    let model = &job.environment.model;
    assert_eq!(model.assets.len(), CHECKPOINT.len());
    for asset in &model.assets {
        let bytes = std::fs::read(path.join(&asset.name)).unwrap();
        assert_eq!(asset.object, ContentRef::for_bytes(&bytes));
        if asset.name != "model.safetensors" {
            let staged = hellas_channel::content::read(
                &job.content.0,
                &job.content.1,
                asset.object,
                asset.object.bytes(),
            )
            .await
            .unwrap();
            assert_eq!(&staged[..], bytes);
        }
    }
    assert!(
        hellas_channel::content::read(&job.content.0, &job.content.1, object, object.bytes())
            .await
            .is_err()
    );
    let [setup, start] = job.plan.calls.as_slice() else {
        panic!("expected setup and the decoder prefix")
    };
    assert_eq!(setup.entry, "whisper.setup");
    assert_eq!(start.entry, START);
    // Language, start, task and no-timestamps tokens.
    assert_eq!(
        start.args[1..5],
        [Arg::U64(5), Arg::U64(4), Arg::U64(6), Arg::U64(7)]
    );
    let step = job.plan.step.as_ref().unwrap();
    assert_eq!(step.entry, CHUNK);
    // The token limit and the end-of-text token.
    assert_eq!(
        step.args[..2],
        [StepArg::Arg(Arg::U64(4)), StepArg::Arg(Arg::U64(3))]
    );
    // Four tokens fit one chunk, and the job stops at end of text.
    assert_eq!(
        step.stop,
        Stop {
            any_of: vec![1, 2],
            max_steps: 1
        }
    );
    assert_eq!(step.emit, STATUS);
    // Every state slot START binds is carried through each chunk, and the
    // token buffer is the declared result.
    let state: Vec<_> = start
        .bind
        .iter()
        .map(|b| match b {
            Bind::Name(name) => StepArg::Arg(Arg::Slot { name: name.clone() }),
            Bind::Discard => panic!("discarded decode state"),
        })
        .collect();
    assert_eq!(step.args[4..4 + state.len()], state);
    assert_eq!(step.bind[..start.bind.len()], start.bind);
    assert_eq!(step.bind.last(), Some(&Bind::Name(STATUS.into())));
    assert_eq!(start.bind[1], Bind::Name(OUTPUT.into()));
    assert_eq!(job.plan.outputs[0].slot, OUTPUT);
    let decoder = step.args.len() - 4 - state.len();
    assert_eq!(
        step.args[4 + state.len()..],
        start.args[start.args.len() - decoder..]
            .iter()
            .cloned()
            .map(StepArg::Arg)
            .collect::<Vec<_>>()
    );
    let config = Config::read(path).unwrap();
    let names = catena_models::whisper::graph::encoder_names(&config)
        .into_iter()
        .chain(catena_models::whisper::graph::cross_names(&config))
        .chain(catena_models::whisper::graph::decoder_names(&config));
    let (base, header) =
        catena_models::weights::read_safetensors_header(bytes.as_slice(), object.bytes()).unwrap();
    let tensors = header
        .tensors()
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut i = 0;
    for (arg, name) in start.args[7..].iter().zip(names) {
        let tensor = &tensors[&name];
        let (start, end) = tensor.data_offsets;
        let range = Arg::Asset {
            name: "model.safetensors".into(),
            offset: (base + start) as u64,
            bytes: (end - start) as u64,
        };
        if tensor.dtype == safetensors::Dtype::BF16 {
            assert_eq!(*arg, range);
        } else {
            assert_eq!(setup.args[i], range);
            let Bind::Name(slot) = &setup.bind[i] else {
                panic!("missing setup output")
            };
            assert_eq!(*arg, Arg::Slot { name: slot.clone() });
            i += 1;
        }
    }
    assert_eq!(i, setup.args.len());
    assert!(i > 0 && i < start.args.len() - 7);
    assert_eq!(
        job.plan.outputs[0].kind,
        OutputKind::Buffer { max_bytes: 56 }
    );
    assert_eq!(
        job.inputs.iter().find(|a| a.name == "features").unwrap(),
        &floats("features", &audio::log_mel(&[0.; 400]).unwrap())
    );
}

#[tokio::test]
async fn decode_validates_the_result_header_and_decodes_client_side() {
    let model = ModelPackage::open(
        fixture(),
        &crate::model::evaluator(crate::model::GpuDialect::Hip, "gfx1151"),
    )
    .await
    .unwrap();
    let output = |values: &[u64]| InvocationOutput {
        outcome: Outcome::Succeeded,
        artifacts: vec![Artifact::new(
            OUTPUT,
            "catena.bytes.v1",
            values.iter().flat_map(|n| n.to_le_bytes()).collect(),
        )],
        metadata: JsonBytes(
            hellas_rpc::canonical_dag_cbor(&RunMetadata {
                steps: 0,
                stop: None,
            })
            .unwrap(),
        ),
    };
    let ModelResponse::Transcription(result) =
        model.decode(&output(&[2, 5, 1, 0, 1, 0, 0])).unwrap()
    else {
        panic!()
    };
    assert_eq!(result.text, "hi there");
    assert_eq!(result.tokens, [0, 1]);
    assert_eq!(result.language, "en");
    let error = model.decode(&output(&[2, 5, 0, 0, 1, 0, 0])).unwrap_err();
    assert_eq!(
        error.to_string(),
        "transcription reached the token limit; retry a shorter recording"
    );
    for values in [
        [5, 5, 1, 0, 1, 0, 0],
        [2, 5, 2, 0, 1, 0, 0],
        [2, 4, 1, 0, 1, 0, 0],
        [2, 5, 1, 8, 1, 0, 0],
    ] {
        assert!(model.decode(&output(&values)).is_err());
    }
    assert!(
        model
            .render_job(&ModelRequest::Transcription {
                samples: &[0.; 400],
                language: Some("xx"),
                max_new_tokens: 1
            })
            .await
            .is_err()
    );
    assert!(
        model
            .render_job(&ModelRequest::Transcription {
                samples: &[0.; 400],
                language: None,
                max_new_tokens: 5
            })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn changing_tokenizer_bytes_changes_model_and_manifest() {
    let original = fixture();
    let directory = tempfile::tempdir().unwrap();
    for name in CHECKPOINT {
        std::fs::copy(original.join(name), directory.path().join(name)).unwrap();
    }
    let tokenizer = directory.path().join("tokenizer.json");
    let bytes = std::fs::read(&tokenizer).unwrap();
    std::fs::write(tokenizer, [bytes.as_slice(), b"\n"].concat()).unwrap();
    let evaluator = crate::model::evaluator(crate::model::GpuDialect::Hip, "gfx1151");
    let before = ModelPackage::open(original, &evaluator).await.unwrap();
    let after = ModelPackage::open(directory.path(), &evaluator)
        .await
        .unwrap();
    assert_ne!(
        before.model().content_id().unwrap(),
        after.model().content_id().unwrap()
    );
    assert_ne!(before.programs().unwrap(), after.programs().unwrap());
}

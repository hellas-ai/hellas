impl ModelPackage {
    async fn text_job(
        &self,
        prompt_ids: &[u64],
        max_new: u64,
        stops: &[u64],
    ) -> Result<ComputeJob> {
        self.render_job(&ModelRequest::Text {
            prompt_ids,
            max_new,
            stops,
        })
        .await
    }
}
use super::*;
use crate::model::gguf;
use hellas_rpc::{ContentRef, protocol::invocation::compute::*};
use std::fs::File;

fn fixture() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/model/package/mini-qwen3.gguf")
}

#[tokio::test]
async fn canonical_qwen3_job_bytes_are_stable() {
    let package = ModelPackage::open(
        &fixture(),
        &crate::model::evaluator(crate::model::GpuDialect::Hip, "gfx1151"),
    )
    .await
    .unwrap();
    let job = package.text_job(&[2, 1], 2, &[0, 0]).await.unwrap();
    assert_eq!(
        job.environment.canonical_bytes().unwrap(),
        include_bytes!("qwen3-environment.cbor")
    );
    assert_eq!(
        job.plan.canonical_bytes().unwrap(),
        include_bytes!("qwen3-plan.cbor")
    );
}

#[tokio::test]
async fn signed_qwen3_tokens_verify_the_stop_reason() -> Result<()> {
    use hellas_rpc::{
        Assurance, JsonBytes, canonical_dag_cbor,
        protocol::invocation::{InvocationInput, InvocationRequest, MAX_INVOCATION_BYTES, output},
    };

    let package = ModelPackage::open(
        &fixture(),
        &crate::model::evaluator(crate::model::GpuDialect::Hip, "gfx1151"),
    )
    .await?;
    let job = package.text_job(&[2, 1], 2, &[0, 0]).await?;
    let step = job.plan.step.as_ref().unwrap();
    assert_eq!(step.chunks, [Chunk::tokens("next")]);
    assert_eq!(
        step.stop,
        Some(Stop {
            slot: "next".into(),
            any_of: vec![0, 3]
        })
    );

    let runner = hellas_auth::ProducerSigningKey::generate();
    let input = InvocationInput {
        parameters: JsonBytes(job.plan.canonical_bytes()?),
        artifacts: job.inputs,
    };
    let request = InvocationRequest {
        execution_environment: package.programs()?[0].content_id(),
        input: input.content_id()?,
        runner_public_key: runner.public_key(),
        nonce: [1; 32],
        assurance: Assurance::ProducerSigned,
        retain: true,
    };
    let chunk = &step.chunks[0];
    for (tokens, stop) in [
        ([1u32, 3], StopReason::Matched(3)),
        ([1, 2], StopReason::MaxSteps),
    ] {
        let bytes = tokens
            .into_iter()
            .map(u64::from)
            .flat_map(u64::to_le_bytes)
            .collect();
        let result = InvocationOutput {
            outcome: output::Outcome::Succeeded,
            artifacts: vec![Artifact::new(&chunk.name, &chunk.format, bytes)],
            metadata: JsonBytes(canonical_dag_cbor(&RunMetadata {
                steps: 2,
                stop: Some(stop),
            })?),
        };
        let events = result.sign(&request, &runner, 8)?;
        let verified = output::verify(
            &request,
            &runner.public_key(),
            &events,
            MAX_INVOCATION_BYTES,
        )?;
        validate_output(&job.plan, &verified)?;
        assert_eq!(verified.metadata, result.metadata);
        let ModelResponse::Tokens(decoded) = package.decode(&verified)? else {
            panic!("expected Qwen3 tokens")
        };
        assert_eq!(decoded, tokens);
    }
    Ok(())
}

/// `hellas program` prints what `serve --program` admits: it must be the
/// manifest of every job the model renders, whatever the request.
#[tokio::test]
async fn program_is_the_manifest_every_rendered_job_runs() {
    let qwen = ModelPackage::open(
        &fixture(),
        &crate::model::evaluator(crate::model::GpuDialect::Hip, "gfx1151"),
    )
    .await
    .unwrap();
    for (prompt, max_new) in [(&[2, 1][..], 2), (&[1][..], 1)] {
        let job = qwen.text_job(prompt, max_new, &[0]).await.unwrap();
        let manifest = job
            .environment
            .manifest(&crate::model::evaluator(
                crate::model::GpuDialect::Hip,
                "gfx1151",
            ))
            .unwrap();
        assert_eq!(qwen.programs().unwrap()[0], manifest);
    }
    let whisper = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/model/whisper/mini");
    let whisper = ModelPackage::open(
        &whisper,
        &crate::model::evaluator(crate::model::GpuDialect::Hip, "gfx1151"),
    )
    .await
    .unwrap();
    for (language, max_new_tokens) in [(Some("en"), 4), (None, 2)] {
        let job = whisper
            .render_job(&ModelRequest::Transcription {
                samples: &[0.; 400],
                language,
                max_new_tokens,
            })
            .await
            .unwrap();
        let manifest = job
            .environment
            .manifest(&crate::model::evaluator(
                crate::model::GpuDialect::Hip,
                "gfx1151",
            ))
            .unwrap();
        assert_eq!(whisper.programs().unwrap()[0], manifest);
    }
}

#[tokio::test]
async fn tiny_gguf_renders_the_complete_qwen3_step_job() {
    let package = ModelPackage::open(
        &fixture(),
        &crate::model::evaluator(crate::model::GpuDialect::Hip, "gfx1151"),
    )
    .await
    .unwrap();
    let job = package.text_job(&[2, 1], 2, &[0, 0]).await.unwrap();

    let [source] = job.environment.sources[..] else {
        panic!("one rendered source")
    };
    let sources = package.program_sources().await.unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(ContentRef::for_bytes(sources[0].as_bytes()), source);
    assert!(
        std::str::from_utf8(
            &hellas_channel::content::read(
                &job.content.0,
                &job.content.1,
                source,
                (source).bytes()
            )
            .await
            .unwrap()
        )
        .unwrap()
        .contains("qwen3")
    );
    let root = job.environment.canonical_bytes().unwrap();
    assert_eq!(
        *hellas_channel::content::read(
            &job.content.0,
            &job.content.1,
            ContentRef::for_bytes(&root),
            (ContentRef::for_bytes(&root)).bytes()
        )
        .await
        .unwrap(),
        root
    );
    let [ref asset] = job.environment.model.assets[..] else {
        panic!("one weights asset")
    };
    assert_eq!(asset.name, "weights");
    assert_eq!(
        asset.object.bytes(),
        std::fs::metadata(fixture()).unwrap().len()
    );
    assert!(matches!(
        hellas_channel::content::read(
            &job.content.0,
            &job.content.1,
            asset.object,
            (asset.object).bytes()
        )
        .await,
        Err(hellas_store::content::Error::Missing)
    ));

    assert_eq!(
        job.inputs,
        vec![Artifact::new(
            "prompt",
            "catena.u64le.v1",
            [2u64, 1].iter().flat_map(|n| n.to_le_bytes()).collect()
        )]
    );
    assert_eq!(
        job.plan.calls,
        vec![Call {
            entry: "qwen3.init".into(),
            args: vec![Arg::U64(4)],
            bind: vec![Bind::Name("s0".into()), Bind::Name("s1".into())],
        }]
    );
    assert!(job.plan.outputs.is_empty());
    let step = job.plan.step.unwrap();
    assert_eq!(step.entry, "qwen3");
    assert_eq!(
        step.args[..5],
        [
            StepArg::FirstThen {
                first: Arg::Input {
                    object: "prompt".into()
                },
                then: Arg::Slot {
                    name: "next".into()
                }
            },
            StepArg::Arg(Arg::Slot { name: "s0".into() }),
            StepArg::Arg(Arg::Slot { name: "s1".into() }),
            StepArg::Arg(Arg::U64(4)),
            StepArg::FirstThen {
                first: Arg::U64(0),
                then: Arg::Counter { base: 1 }
            },
        ]
    );
    // The table order deliberately differs from the entry's weight order.
    let header = gguf::read_header(&mut File::open(fixture()).unwrap()).unwrap();
    let range = |name: &str| {
        let t = header.tensors.iter().find(|t| t.name == name).unwrap();
        StepArg::Arg(Arg::Asset {
            name: "weights".into(),
            offset: t.offset,
            bytes: t.bytes,
        })
    };
    assert_eq!(step.args.len(), 5 + 14);
    assert_eq!(step.args[5], range("token_embd.weight"));
    assert_eq!(
        step.args[5],
        *step.args.last().unwrap(),
        "tied output embedding aliases the same GGUF range"
    );
    assert_eq!(
        step.bind,
        vec![
            Bind::Name("s0".into()),
            Bind::Name("s1".into()),
            Bind::Discard,
            Bind::Name("next".into())
        ]
    );
    assert_eq!(step.max_steps, 2);
}

#[tokio::test]
async fn empty_oversized_and_out_of_vocabulary_requests_are_refused() {
    let package = ModelPackage::open(
        &fixture(),
        &crate::model::evaluator(crate::model::GpuDialect::Hip, "gfx1151"),
    )
    .await
    .unwrap();
    assert!(package.text_job(&[], 1, &[]).await.is_err());
    assert!(package.text_job(&[2], 0, &[]).await.is_err());
    assert!(package.text_job(&[2], 128, &[]).await.is_err());
    assert!(package.text_job(&[2], u64::MAX, &[]).await.is_err());
    assert!(package.text_job(&[4], 1, &[]).await.is_err());
    assert!(package.text_job(&[2], 1, &[4]).await.is_err());
    assert!(package.text_job(&[2], 127, &[3]).await.is_ok());
}

mod qwen35;

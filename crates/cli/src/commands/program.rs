use super::CliResult;

pub(crate) async fn precompile(
    package: &hellas_client::model::ModelPackage,
    evaluator: &str,
    out: &std::path::Path,
    clock: &impl commonware_runtime::Clock,
) -> CliResult {
    use hellas_rpc::protocol::invocation::{Admission, compute::Environment};
    let mut admissions = package.compute_admissions()?;
    let sources = package.program_sources().await?;
    anyhow::ensure!(sources.len() == admissions.len(), "incomplete program set");
    for (source, admission) in sources.into_iter().zip(&mut admissions) {
        let manifest = Environment {
            sources: vec![hellas_rpc::ContentRef::for_bytes(source.as_bytes())],
            model: package.model().clone(),
        }
        .manifest(evaluator)?;
        let Admission::Compute(rule) = admission else {
            anyhow::bail!("expected a Compute program")
        };
        let program = manifest.content_id();
        anyhow::ensure!(
            rule.program == Some(program),
            "rendered program differs from admission"
        );
        rule.model = manifest.model();
        let start = clock.current();
        hellas_executor::catena::native::precompile(out, evaluator, program, source)
            .map_err(anyhow::Error::from_boxed)?;
        let elapsed = clock.current().duration_since(start).unwrap_or_default();
        eprintln!(
            "precompiled {program} for {evaluator} in {:.3}s",
            elapsed.as_secs_f64()
        );
    }
    std::fs::write(
        out.join("admissions.json"),
        serde_json::to_vec_pretty(&admissions)?,
    )?;
    Ok(())
}

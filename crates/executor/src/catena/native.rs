//! A trusted store binds the exact admitted manifest to its rendered source
//! and ABI. Native code is shared by modules with the same architecture and key.
use super::compile;
use catena_lang::codegen::GpuDialect;
use hellas_rpc::{ContentId, protocol::invocation::compute};
use std::{fs, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn target(evaluator: &str) -> Result<(GpuDialect, &str)> {
    for dialect in [GpuDialect::Hip, GpuDialect::Cuda] {
        if let Some(arch) = compute::architecture(evaluator, compile::name(dialect)) {
            return Ok((dialect, arch));
        }
    }
    Err(format!("unsupported Catena evaluator {evaluator}").into())
}

/// Run the same frontend as the isolated compiler, once at build time.
pub fn precompile(root: &Path, evaluator: &str, program: ContentId, source: String) -> Result<()> {
    let (dialect, arch) = target(evaluator)?;
    let module = compile::compile_sources(&[source], dialect)?;
    module.precompile(arch, &root.join("native"))?;
    let programs = root.join("programs");
    fs::create_dir_all(&programs)?;
    fs::write(
        programs.join(program.to_string()),
        bincode::serialize(&module)?,
    )?;
    Ok(())
}

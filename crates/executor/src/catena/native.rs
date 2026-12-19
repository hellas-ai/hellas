//! A trusted store binds the exact admitted manifest to its rendered source
//! and ABI. Native code is shared by modules with the same architecture and key.
use super::compile;
use bincode::Options;
use catena_lang::codegen::GpuDialect;
use catena_lang::runtime::RuntimeModule;
use hellas_rpc::protocol::invocation::Admission;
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

impl crate::Native {
    pub(super) fn config(&self) -> catena_lang::runtime::NativeConfig {
        catena_lang::runtime::NativeConfig {
            stores: self.stores.iter().map(|p| p.join("native")).collect(),
            compile: self.compile,
        }
    }

    /// Check the manifest before looking up a shared library. Different
    /// weights may share a native key, but never a program admission.
    pub(crate) fn module(
        &self,
        evaluator: &str,
        program: ContentId,
    ) -> Result<Option<RuntimeModule>> {
        let (dialect, arch) = target(evaluator)?;
        for root in &self.stores {
            let path = root.join("programs").join(program.to_string());
            let bytes = match hellas_private::read_bounded_regular_file(
                &path,
                compile::MAX_MODULE_BYTES as usize,
            ) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let module: RuntimeModule = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .with_limit(compile::MAX_MODULE_BYTES)
                .reject_trailing_bytes()
                .deserialize(&bytes)?;
            if module.dialect != dialect {
                return Err(format!("program {program} does not target {evaluator}").into());
            }
            if !self.compile {
                let key = module.native_key(arch)?;
                let library = root.join("native").join(format!("{key}.so"));
                match library.metadata() {
                    Ok(m) if m.is_file() && m.len() > 0 => {}
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {
                        return Err(format!(
                            "missing or empty precompiled module for program {program} at {}",
                            library.display()
                        )
                        .into());
                    }
                }
            }
            return Ok(Some(module));
        }
        if self.compile {
            Ok(None)
        } else {
            Err(format!("program {program} is not precompiled for {evaluator}").into())
        }
    }

    pub fn check_admissions(&self, admissions: &[Admission], evaluators: &[&str]) -> Result<()> {
        if self.compile {
            return Ok(());
        }
        for admission in admissions {
            let Admission::Compute(rule) = admission else {
                continue;
            };
            let (Some(evaluator), Some(program)) = (rule.evaluator.as_deref(), rule.program) else {
                return Err(
                    "execution.native.compile = false requires exact Compute admissions".into(),
                );
            };
            if !evaluators.contains(&evaluator) {
                return Err(
                    format!("no local backend for precompiled evaluator {evaluator}").into(),
                );
            }
            self.module(evaluator, program)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_rpc::protocol::invocation::Match;

    #[test]
    fn startup_rejects_an_admitted_program_missing_from_the_store() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let native = crate::Native {
            stores: vec![dir.path().to_owned()],
            compile: false,
        };
        let evaluator = compute::evaluator("hip", "gfx1151");
        let program = hellas_rpc::ContentRef::for_bytes(b"missing").id();
        let rule = Admission::Compute(Match {
            evaluator: Some(evaluator.clone()),
            program: Some(program),
            ..Default::default()
        });
        let error = native.check_admissions(&[rule], &[&evaluator]).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("program {program} is not precompiled for {evaluator}")
        );
        Ok(())
    }

    #[test]
    fn store_only_checks_program_and_native_target_before_serving() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let mut native = crate::Native {
            stores: vec![root.to_owned()],
            compile: false,
        };
        let evaluator = compute::evaluator("cuda", "sm_89");
        let id = hellas_rpc::ContentRef::for_bytes(b"admitted").id();
        let rule = Admission::Compute(Match {
            evaluator: Some(evaluator.clone()),
            program: Some(id),
            ..Default::default()
        });
        let rules = &[rule];
        let local = &[evaluator.as_str()];
        assert!(
            native
                .check_admissions(&[Admission::evaluator(evaluator.clone())], local)
                .is_err()
        );
        let module = RuntimeModule::new(GpuDialect::Cuda, "generated", []);
        fs::create_dir(root.join("programs"))?;
        fs::create_dir(root.join("native"))?;
        fs::write(
            root.join("programs").join(id.to_string()),
            bincode::serialize(&module)?,
        )?;
        let library = |arch| -> Result<_> {
            Ok(root
                .join("native")
                .join(format!("{}.so", module.native_key(arch)?)))
        };
        fs::write(library("sm_80")?, b"wrong device")?;
        assert!(native.check_admissions(rules, local).is_err());
        fs::write(library("sm_89")?, b"")?;
        assert!(native.check_admissions(rules, local).is_err());
        fs::write(library("sm_89")?, b"installed")?;
        native.check_admissions(rules, local)?;
        assert!(native.check_admissions(rules, &[]).is_err());
        assert_eq!(native.module(&evaluator, id)?, Some(module));
        let other = hellas_rpc::ContentRef::for_bytes(b"other").id();
        assert!(native.module(&evaluator, other).is_err());
        native.compile = true;
        assert!(native.module(&evaluator, other)?.is_none());
        Ok(())
    }
}

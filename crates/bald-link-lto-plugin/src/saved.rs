//! Publish LLVMgold native tasks with the ELF LLD saved-object names.
use anyhow::{Context, Result};
use bald_lto_index::Plan;
use std::path::{Path, PathBuf};

pub fn native_objects(plan: &Plan<'_>, output: &Path, arguments: &[String], objects: &[PathBuf]) -> Result<()> {
    let partitions = arguments
        .iter()
        .rev()
        .find_map(|option| option.strip_prefix("lto-partitions="))
        .map_or(Ok(1), str::parse::<u32>)?;
    let mut prefix = output.as_os_str().to_os_string();
    prefix.push(".lto.o");
    if let Some(path) = arguments.iter().rev().find_map(|option| option.strip_prefix("obj-path=")) {
        prefix = path.into();
    }
    let emitted: rustc_hash::FxHashSet<&Path> = objects.iter().map(PathBuf::as_path).collect();
    let directory = tempfile::Builder::new().prefix("bald-lto-native-").tempdir()?;
    let mut files = Vec::new();
    let mut save = |task: u32, module: &Path| -> Result<()> {
        let mut source = prefix.clone();
        if task != 0 {
            source.push(task.to_string());
        }
        // LLVM may omit a task with no surviving definitions.
        let source = Path::new(&source);
        if !emitted.contains(source) {
            return Ok(());
        }
        let target = bald_llvm_lto_types::temporary_path(output, module, task, "o");
        if source != target {
            let staged = directory.path().join(task.to_string());
            std::fs::copy(source, &staged)
                .with_context(|| format!("staging LTO native object {}", target.display()))?;
            files.push((staged, target));
        }
        Ok(())
    };
    for task in 0..partitions {
        save(task, Path::new("ld-temp.o"))?;
    }
    let mut task = partitions;
    for (_, module, bytes) in &plan.inputs {
        if bald_llvm_irsymtab::bitstream::is_thin(bytes)? {
            save(task, Path::new(module))?;
            task += 1;
        }
    }
    if !files.is_empty() {
        bald_lto_assembly::Publication { directory: directory.path().to_owned(), files, sidecars: None }.publish()?;
    }
    Ok(())
}

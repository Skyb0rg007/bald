//! Select ELF LLD side outputs after LLVMgold's generated objects are consumed.
use anyhow::{Context, Result};
use bald_lto_control::SaveTempsStage;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// LLVMgold cannot select individual save-temp hooks. Keep only the requested
/// stages after the linker has mapped its native inputs. Ordinary links never
/// call this function, and ordinary saved links do not scan directories.
pub fn select<'a>(
    output: &Path,
    arguments: &[String],
    inputs: impl Iterator<Item = &'a str>,
    objects: &[PathBuf],
) -> Result<()> {
    let selected: Vec<_> = arguments
        .iter()
        .filter_map(|arg| match bald_lto_control::Control::parse(arg) {
            Some(bald_lto_control::Control::SaveTemps(stage)) => Some(stage),
            _ => None,
        })
        .collect();
    let all = selected.is_empty() || selected.contains(&"all");
    // Gold appends a task number *after* .o. LLD publishes these under its own
    // names before input integration, so these duplicate files are now unused.
    let native_prefix = arguments.iter().rev().find_map(|arg| arg.strip_prefix("obj-path="));
    let default_prefix = format!("{}.lto.o", output.display());
    let native_prefix = native_prefix.unwrap_or(&default_prefix);
    for object in objects {
        if let Some(task) = object.to_str().and_then(|path| path.strip_prefix(native_prefix))
            && !task.is_empty()
            && task.bytes().all(|b| b.is_ascii_digit())
        {
            remove(object)?;
        }
    }
    if all {
        return Ok(());
    }
    let mut prefixes = BTreeSet::new();
    prefixes.insert(output.to_path_buf());
    prefixes.extend(inputs.map(PathBuf::from));
    for prefix in prefixes {
        let directory = prefix.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let Some(base) = prefix.file_name().and_then(|name| name.to_str()) else { continue };
        let base = format!("{base}.");
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).context("reading LTO saved-stage directory"),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix(&base)) else { continue };
            if let Some(stage) = stage(suffix)
                && !selected.contains(&stage.name())
            {
                remove(&entry.path())?;
            }
        }
    }
    Ok(())
}

fn stage(suffix: &str) -> Option<SaveTempsStage> {
    if suffix == "resolution.txt" {
        return Some(SaveTempsStage::Resolution);
    }
    if suffix == "index.bc" || suffix == "index.dot" {
        return Some(SaveTempsStage::CombinedIndex);
    }
    if suffix == "lto.o"
        || suffix.strip_prefix("lto.").is_some_and(|part| {
            part.strip_suffix(".o")
                .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
        })
    {
        return Some(SaveTempsStage::Prelink);
    }
    use SaveTempsStage::{Import, Internalize, Opt, Precodegen, Preopt, Promote};
    [Preopt, Promote, Internalize, Import, Opt, Precodegen]
        .into_iter()
        .find(|stage| suffix.strip_suffix(".bc").is_some_and(|name| name.ends_with(&format!(".{}", stage.name()))))
}

fn remove(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing unselected LTO output {}", path.display())),
    }
}

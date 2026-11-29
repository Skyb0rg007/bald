use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

pub(crate) fn copy_tree(source: &Path, output: &Path) -> Result<()> {
    let directory = source.canonicalize().with_context(|| format!("Resolving {}", source.display()))?;
    let target = if output.try_exists()? {
        output.canonicalize()?
    } else {
        output
            .parent()
            .context("Expected an output parent")?
            .canonicalize()?
            .join(output.file_name().context("Expected an output name")?)
    };
    ensure!(!target.starts_with(directory), "Cannot copy {} into {}", source.display(), output.display());
    copy(source, output, &mut Vec::new())
}

fn copy(source: &Path, output: &Path, ancestors: &mut Vec<PathBuf>) -> Result<()> {
    let metadata = fs::metadata(source).with_context(|| format!("Reading {}", source.display()))?;
    if metadata.is_file() {
        fs::copy(source, output)?;
    } else {
        ensure!(metadata.is_dir(), "Expected a file or directory at {}", source.display());
        let directory = source.canonicalize()?;
        ensure!(!ancestors.contains(&directory), "Directory symlink cycle at {}", source.display());
        ancestors.push(directory);
        fs::create_dir_all(output)?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            copy(&entry.path(), &output.join(entry.file_name()), ancestors)?;
        }
        ancestors.pop();
    }
    Ok(())
}

pub(crate) fn make_executable(file: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(file, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

pub(crate) fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    fs::write(path, bytes)?;
    Ok(())
}

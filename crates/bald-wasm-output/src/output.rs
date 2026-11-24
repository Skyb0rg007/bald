//! Stage large literal data in the destination filesystem before atomic publication.
use anyhow::Result;
use bald_error::implementation::{io_context as io_lit, io_context_message as io_msg};
use std::io::Write;
use std::path::Path;

pub struct Staged(tempfile::NamedTempFile);

impl Staged {
    pub fn new<'a>(
        path: &Path,
        prefix: &[u8],
        segments: impl Iterator<Item = (Option<u64>, &'a [u8])> + Clone,
        memory64: bool,
    ) -> Result<Self> {
        let mut file = temporary_for(path)?;
        let mut sparse = bald_output_bytes::SparseFileWriter::new(file.as_file_mut())?;
        let mut writer = std::io::BufWriter::with_capacity(64 * 1024, &mut sparse);
        writer.write_all(prefix)?;
        crate::segments::write_data(&mut writer, segments, memory64)?;
        writer.flush()?;
        drop(writer);
        Ok(Self(file))
    }

    pub fn finish(mut self, tail: &[u8], path: &Path) -> Result<()> {
        self.0.write_all(tail)?;
        if bald_special_output::is_special(path) {
            self.0.flush()?;
            return bald_special_output::copy_into(self.0.path(), path);
        }
        publish(self.0, path)
    }

    pub fn complete(mut self, tail: &[u8]) -> Result<tempfile::NamedTempFile> {
        self.0.write_all(tail)?;
        self.0.flush()?;
        Ok(self.0)
    }
}

/// A temporary file for linking `output`: beside it, to rename it into
/// place, or for a device such as `/dev/null`, whose directory need not be
/// writable, in the system's temporary directory.
pub fn temporary_for(output: &Path) -> Result<tempfile::NamedTempFile> {
    if bald_special_output::is_special(output) {
        return temporary(&std::env::temp_dir());
    }
    temporary(output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))
}

/// A temporary output in `parent`, created like the ELF outputs and
/// wasm-ld's: mode 0777 less the umask, rather than tempfile's 0600.
pub(crate) fn temporary(parent: &Path) -> Result<tempfile::NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o777))
    };
    #[cfg(not(unix))]
    let builder = &mut builder;
    builder.tempfile_in(parent).map_err(|error| io_lit(error, "creating WebAssembly output"))
}

/// Rename a finished temporary output to `path` without renaming over the
/// previous one, which on ext4 would write the whole new file to disk inside
/// the rename (see `bald_output_stage`); the previous output is then removed.
pub fn publish(temporary: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    let temporary = temporary.into_temp_path();
    let previous = bald_output_stage::publish(&temporary, path)
        .map_err(|error| io_msg(error, format!("writing {}", path.display())))?;
    // Published: the temporary name now holds the previous output, if any.
    let _ = temporary.keep();
    if let Some(previous) = previous {
        let _ = std::fs::remove_file(previous);
    }
    Ok(())
}

pub struct Linked {
    pub bytes: Vec<u8>,
    pub staged: Option<Staged>,
    /// Where each object's chunks went, when a later link may patch them.
    pub placed: Option<Vec<bald_wasm_incr_snapshot::record::Placed>>,
    /// Where the data ends in memory, for a re-placing patch.
    pub data_end: u64,
}

impl Linked {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, staged: None, placed: None, data_end: 0 }
    }
}

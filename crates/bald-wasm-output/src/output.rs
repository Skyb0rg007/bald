//! Stage large literal data in the destination filesystem before validation.
use anyhow::{Context, Result};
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
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file =
            tempfile::NamedTempFile::new_in(parent).context("creating WebAssembly output")?;
        let mut sparse = bald_output_io::SparseFileWriter::new(file.as_file_mut())?;
        let mut writer = std::io::BufWriter::with_capacity(64 * 1024, &mut sparse);
        writer.write_all(prefix)?;
        crate::segments::write_data(&mut writer, segments, memory64)?;
        writer.flush()?;
        drop(writer);
        Ok(Self(file))
    }

    pub fn finish(mut self, tail: &[u8], threads: Option<usize>, path: &Path) -> Result<()> {
        self.0.write_all(tail)?;
        // Reuse the safe input mapping API only after all writes have finished.
        // The private temporary file stays owned and unchanged during validation.
        {
            let storage = bald_input_storage::LinkStorage::new();
            let context = bald_input_load::InputContext::new(
                &storage,
                bald_input_cache_state::CacheRecorder::disabled(),
                false,
                false,
                None,
            );
            let bytes = bald_input_load::mmap_input(&context, self.0.path())?;
            crate::validate::validate(bytes, threads)
                .context("linked WebAssembly module failed validation")?;
        }
        self.0
            .persist(path)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

/// A private copy of an immutable output prefix. Publication is delayed until
/// the caller has checked the complete module, diagnostics and appended metadata.
pub struct Prepared {
    file: tempfile::NamedTempFile,
    prefix_len: usize,
}
impl Prepared {
    pub fn new(path: &Path, prefix: &[u8]) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file =
            tempfile::NamedTempFile::new_in(parent).context("creating WebAssembly output")?;
        file.write_all(prefix)?;
        Ok(Self {
            file,
            prefix_len: prefix.len(),
        })
    }
    pub fn finish(mut self, bytes: &[u8], path: &Path) -> Result<()> {
        let tail = bytes
            .get(self.prefix_len..)
            .context("prepared output prefix was truncated")?;
        self.file.write_all(tail)?;
        self.file
            .persist(path)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

pub struct Linked {
    pub bytes: Vec<u8>,
    pub validation: Option<(usize, Result<()>)>,
    pub staged: Option<Staged>,
    pub prepared: Option<Result<Prepared>>,
}

impl Linked {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            validation: None,
            staged: None,
            prepared: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prepared_output_stays_private_until_publication() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output.wasm");
        std::fs::write(&path, b"previous").unwrap();
        let staged = Prepared::new(&path, b"core").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        drop(staged);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        Prepared::new(&path, b"core")
            .unwrap()
            .finish(b"core names", &path)
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"core names");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(
            Prepared::new(&path, b"prefix")
                .unwrap()
                .finish(b"x", &path)
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"core names");
    }
}

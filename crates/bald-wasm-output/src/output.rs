//! Stage large literal data in the destination filesystem before atomic publication.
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
        self.0
            .persist(path)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

pub struct Linked {
    pub bytes: Vec<u8>,
    pub staged: Option<Staged>,
    /// Where each object's chunks went, when a later link may patch them.
    pub placed: Option<Vec<bald_wasm_incr_snapshot::record::Placed>>,
}

impl Linked {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            staged: None,
            placed: None,
        }
    }
}

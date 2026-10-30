//! Read-only mappings opened by routing and consumed by a cold invocation.
use crate::CachePaths;
use anyhow::{Context as _, Result};
use bald_input_snapshots::Read;
use bald_input_storage::LinkStorage;
use memmap2::MmapOptions;
use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};

const MAX_ITEM: u64 = 4 << 20;
const MAX_BYTES: u64 = 64 << 20;

#[derive(Default)]
pub struct Inputs<'a> {
    policy: Option<CachePaths>,
    files: BTreeMap<PathBuf, Read<'a>>,
    bytes: u64,
}

impl<'a> Inputs<'a> {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
    pub fn new(policy: Option<&CachePaths>) -> Self {
        Self {
            policy: policy.cloned(),
            ..Self::default()
        }
    }

    /// Open and stat once, under the loader's namespace policy. Nonblocking
    /// opens reject streams without waiting for a writer during inspection.
    pub fn inspect(&self, path: &Path) -> Result<(File, Metadata)> {
        #[cfg(not(unix))]
        if !std::fs::metadata(path)?.is_file() {
            anyhow::bail!("not an ordinary input");
        }
        let (file, metadata) = match &self.policy {
            Some(policy) => policy.inspect_input(path)?,
            None => {
                let mut options = std::fs::OpenOptions::new();
                options.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.custom_flags(libc::O_NONBLOCK);
                }
                (
                    options
                        .open(path)
                        .with_context(|| format!("cannot open {}", path.display()))?,
                    None,
                )
            }
        };
        let metadata = metadata.map_or_else(|| file.metadata(), Ok)?;
        if !metadata.is_file() {
            anyhow::bail!("not an ordinary input");
        }
        if let Some(policy) = &self.policy {
            policy.check_opened(path, Some(&file), Some(&metadata))?;
        }
        Ok((file, metadata))
    }

    /// A mapped header and the later input body share one guarded opening.
    pub fn header(
        &mut self,
        path: &Path,
        file: &File,
        now: Metadata,
        storage: &'a LinkStorage,
    ) -> Result<[u8; 20]> {
        let mut header = [0; 20];
        if now.len() < 20
            || now.len() > MAX_ITEM
            || self.bytes.saturating_add(now.len()) > MAX_BYTES
        {
            if bald_input_io::read_full(file, &mut header)? != header.len() {
                anyhow::bail!("truncated input header");
            }
            return Ok(header);
        }
        // SAFETY: an ordinary input of this invocation. Like the regular
        // loader, retain the read-only mapping until link storage is dropped.
        let map = unsafe { MmapOptions::new().len(now.len() as usize).map(file) }?;
        header.copy_from_slice(&map[..20]);
        self.bytes += now.len();
        self.files.insert(
            path.to_owned(),
            Read {
                stable: false,
                hash: 0,
                data: storage.retain(map),
                metadata: now,
            },
        );
        Ok(header)
    }

    /// No metadata from this handoff may authorize cache reuse or publication.
    /// Cached invocations and changed namespace policies use the normal loader.
    pub fn read_cold(
        &self,
        path: &Path,
        policy: Option<&CachePaths>,
        cached: bool,
    ) -> Option<Read<'a>> {
        if cached || self.policy.as_ref() != policy {
            return None;
        }
        let read = self.files.get(path)?;
        Some(Read {
            stable: false,
            hash: 0,
            data: read.data,
            metadata: read.metadata.clone(),
        })
    }
}

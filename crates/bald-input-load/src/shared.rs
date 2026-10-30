//! Raw admission reads share the normal loader's opened-generation mappings.
use super::{InputContext, map_large};
use anyhow::Result;
use bald_error::implementation::io_context_message as io_msg;
#[cfg(target_os = "linux")]
use bald_input_io::locks::LockIgnoringPoison;
#[cfg(target_os = "linux")]
use bald_input_snapshots::mapping;
use std::fs::{File, Metadata};
use std::path::Path;

/// Read a host path already named by the cache proof, preserving its raw bytes.
/// Admission adds no input notes or dependencies and applies no remapping or
/// transcoding. Linux raw mappings share every regular-file size by generation.
/// The full loader still records each actual input occurrence.
pub fn read_raw<'link>(context: &InputContext<'link>, path: &Path) -> Result<&'link [u8]> {
    let file = File::open(path)
        .map_err(|error| io_msg(error, format!("cannot open {}", path.display())))?;
    map(context, path, &file, None, None, 0)
}

pub(super) fn map<'link>(
    context: &InputContext<'link>,
    path: &Path,
    file: &File,
    known_len: Option<usize>,
    _metadata: Option<&Metadata>,
    _minimum_shared_len: u64,
) -> Result<&'link [u8]> {
    #[cfg(target_os = "linux")]
    let discovered = if _metadata.is_none() {
        file.metadata().ok()
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let metadata = _metadata.or(discovered.as_ref());
    #[cfg(target_os = "linux")]
    let known_len = known_len.or_else(|| metadata.and_then(|m| usize::try_from(m.len()).ok()));
    #[cfg(target_os = "linux")]
    if let Some(meta) = metadata.filter(|meta| meta.is_file() && meta.len() >= _minimum_shared_len)
    {
        // Wait only for openings of the same generation; failures leave a retry.
        let key = mapping::key(meta);
        let slot = context.shared_mappings[mapping::index(&key)]
            .lock_ignoring_poison()
            .entry(key)
            .or_default()
            .clone();
        let mut mapped = slot.lock_ignoring_poison();
        if let Some(bytes) = *mapped {
            return Ok(bytes);
        }
        let bytes = map_large(context, path, file, known_len)?;
        *mapped = Some(bytes);
        return Ok(bytes);
    }
    map_large(context, path, file, known_len)
}

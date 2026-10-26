//! Aligned, owned pool reads; every proposed value still needs its full digest.
use super::{Entry, MAGIC, MAX_BYTES, MAX_ITEM, MAX_RECORDS, native};
use rustc_hash::FxHashMap;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

type Index = FxHashMap<u64, Entry>;
pub(super) fn load(path: &Path) -> Option<(Vec<u64>, Index, usize, bool)> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let len = usize::try_from(metadata.len()).ok()?;
    if !(8..=MAX_BYTES).contains(&len) {
        return None;
    }
    // u64 storage keeps every aligned raw ELF view suitably aligned, without
    // relying on the allocator's incidental alignment for a Vec<u8>.
    let mut words = vec![0u64; len.div_ceil(8)];
    let data = bytemuck::cast_slice_mut::<u64, u8>(&mut words).get_mut(..len)?;
    file.read_exact(data).ok()?;
    let (entries, count, complete) = decode(data)?;
    Some((words, entries, count, complete))
}
fn decode(data: &[u8]) -> Option<(Index, usize, bool)> {
    if data.get(..8)? != MAGIC {
        return None;
    }
    let mut entries: Index = FxHashMap::default();
    let mut at = 8usize;
    let mut count = 0;
    while at < data.len() && count < MAX_RECORDS {
        let Some((entry, end)) = record(data, at) else {
            break;
        };
        entries.insert(entry.digest, entry);
        at = end;
        count += 1;
    }
    Some((entries, count, at == data.len()))
}
fn record(data: &[u8], at: usize) -> Option<(Entry, usize)> {
    let h = data.get(at..at.checked_add(16)?)?;
    let len = u32::from_le_bytes(h[..4].try_into().ok()?) as usize;
    if h[4..8] != [0; 4] {
        return None;
    }
    let digest = u64::from_le_bytes(h[8..].try_into().ok()?);
    if len > MAX_ITEM || digest == 0 {
        return None;
    }
    let start = at.checked_add(16)?;
    let end = start.checked_add(len)?;
    if !native(data.get(start..end)?) {
        return None;
    }
    Some((
        Entry {
            bytes: start..end,
            digest,
            hash: OnceLock::new(),
        },
        end.checked_next_multiple_of(8)?,
    ))
}

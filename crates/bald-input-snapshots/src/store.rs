//! Append only missing small values; compact within a fixed storage budget.
use super::Snapshots;
#[cfg(target_os = "linux")]
use super::{MAGIC, MAX_BYTES, MAX_RECORDS, MIN_BYTES, MIN_FILES, native, path};
use bald_input_note::Note;
use std::path::Path;

pub fn publish(
    cache: &Path,
    old: Option<&Snapshots<'_>>,
    notes: &[Note<'_>],
    hashes: &[u64],
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux(cache, old, notes, hashes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cache, old, notes, hashes);
        Ok(())
    }
}
#[cfg(target_os = "linux")]
fn linux(
    cache: &Path,
    old: Option<&Snapshots<'_>>,
    notes: &[Note<'_>],
    hashes: &[u64],
) -> std::io::Result<()> {
    use std::io::{Read, Seek, Write};
    use std::os::fd::AsRawFd;
    let eligible: Vec<_> = notes
        .iter()
        .zip(hashes)
        .filter(|(n, hash)| {
            **hash != 0 && (n.stable || !n.racy) && n.size == n.data.len() as u64 && native(n.data)
        })
        .take(MAX_RECORDS)
        .collect();
    if eligible.len() < MIN_FILES
        || eligible.iter().map(|(n, _)| n.data.len()).sum::<usize>() < MIN_BYTES
    {
        return Ok(());
    }
    let mut delta = Vec::new();
    let mut seen = rustc_hash::FxHashSet::default();
    for &(note, &hash) in &eligible {
        if seen.insert(hash) && old.is_none_or(|s| s.bytes(note.size, hash).is_none()) {
            append(&mut delta, note, hash);
            if delta.len() > MAX_BYTES {
                break;
            }
        }
    }
    if delta.is_empty() {
        return Ok(());
    }
    let path = path(cache);
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)?;
    if !file.metadata()?.is_file() {
        return Ok(());
    }
    // SAFETY: an open regular cache descriptor. A busy cache skips this optional
    // publication; readers own their copies and validate each proposed value.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Ok(());
    }
    let len = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
    let mut magic = [0; 8];
    let header_ok = file.read_exact(&mut magic).is_ok() && magic == *MAGIC;
    if header_ok
        && len.saturating_add(delta.len()) <= MAX_BYTES
        && old.is_some_and(|s| s.complete && s.records < MAX_RECORDS / 2)
    {
        file.seek(std::io::SeekFrom::End(0))?;
        return file.write_all(&delta);
    }
    let mut image = MAGIC.to_vec();
    seen.clear();
    for &(note, &hash) in &eligible {
        if !seen.insert(hash) {
            continue;
        }
        if image.len().saturating_add(24 + note.data.len()) > MAX_BYTES {
            break;
        }
        append(&mut image, note, hash);
    }
    replace(&path, &image)
}
#[cfg(target_os = "linux")]
pub(super) fn append(out: &mut Vec<u8>, note: &Note<'_>, hash: u64) {
    out.extend_from_slice(&(note.data.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&hash.to_le_bytes());
    out.extend_from_slice(note.data);
    out.resize(out.len().next_multiple_of(8), 0);
}
#[cfg(target_os = "linux")]
fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let temporary = std::path::PathBuf::from(temporary);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| std::fs::rename(&temporary, path));
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

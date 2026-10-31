//! Reuse requires a complete retained-file hash after all metadata writes.
#![cfg(target_os = "linux")]
use bald_input_cache_format::CacheOutputIdentity;
use bald_input_name::{change_time_ns, metadata_identity, timestamp_tick};
use std::fs::{File, Metadata};
use std::io::Read as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

pub const MIN_SIZE: u64 = 16 << 20;

pub fn supported(file: &File) -> bool {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: a live descriptor and writable filesystem-stat result.
    (unsafe {
        libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) == 0
            && stat.assume_init().f_type == libc::EXT4_SUPER_MAGIC
    }) && file.metadata().is_ok_and(|md| precise(&md))
}
fn precise(md: &Metadata) -> bool {
    timestamp_tick(std::time::Duration::from_nanos(change_time_ns(md))).is_zero()
}
fn open(path: &Path) -> Option<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    file.metadata().ok()?.is_file().then_some(file)
}
fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}
fn cookie(md: &Metadata) -> [u8; 40] {
    let id = metadata_identity(md);
    let mut bytes = [0; 40];
    for (i, value) in [
        id.size,
        id.mtime_ns,
        id.inode,
        id.device,
        change_time_ns(md),
    ]
    .into_iter()
    .enumerate()
    {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}
fn source_matches(file: &File, expected: CacheOutputIdentity) -> bool {
    file.metadata().is_ok_and(|md| {
        CacheOutputIdentity::of(&md, metadata_identity(&md)) == expected.with_digest(None)
    })
}
fn read<const N: usize>(path: &Path) -> Option<[u8; N]> {
    let mut file = open(path)?;
    if file.metadata().ok()?.len() != N as u64 {
        return None;
    }
    let mut bytes = [0; N];
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}
pub fn invalidate(kept: &Path) {
    let _ = std::fs::remove_file(side(kept, ".stamp"));
    let _ = std::fs::remove_file(side(kept, ".digest"));
}
pub fn forget(kept: &Path) {
    let _ = std::fs::remove_file(side(kept, ".digest"));
}

fn record(expected: CacheOutputIdentity) -> Option<[u8; 36]> {
    let digest = expected.digest()?;
    let at = digest.build_id_at()?;
    (at.checked_add(20)? <= expected.identity().size).then_some(())?;
    let mut bytes = [0; 36];
    bytes[..8].copy_from_slice(&expected.identity().size.to_le_bytes());
    bytes[8..16].copy_from_slice(&at.to_le_bytes());
    bytes[16..].copy_from_slice(&digest.bytes());
    Some(bytes)
}
/// A rejection hint only: a forged positive still requires the complete hash.
pub fn remember(output: &Path, kept: &Path, expected: CacheOutputIdentity) {
    let Some(bytes) = record(expected) else {
        return;
    };
    let Some(source) = open(output) else { return };
    let Some(snapshot) = open(kept) else { return };
    let Ok(md) = snapshot.metadata() else { return };
    if supported(&source)
        && supported(&snapshot)
        && source_matches(&source, expected)
        && md.len() == expected.identity().size
        && md.nlink() == 1
        && read::<40>(&side(kept, ".stamp")) == Some(cookie(&md))
    {
        let _ = bald_atomic_write::replace(&side(kept, ".digest"), &bytes);
    }
}
fn hash(file: &File, len: u64, digest: bald_input_cache_format::OutputDigest) -> Option<[u8; 20]> {
    let len = usize::try_from(len).ok()?;
    let at = usize::try_from(digest.build_id_at()?).ok()?;
    let end = at.checked_add(20)?;
    (end <= len).then_some(())?;
    bald_output_digest::digest_reading(len, at..end, |buffer, offset| {
        if file.read_exact_at(buffer, offset).is_err() {
            return false;
        }
        let offset = offset as usize;
        let (start, stop) = (at.max(offset), end.min(offset + buffer.len()));
        start >= stop
            || buffer[start - offset..stop - offset] == digest.bytes()[start - at..stop - at]
    })
}
pub fn refresh(output: &Path, kept: &Path, expected: CacheOutputIdentity) -> bool {
    refresh_checked(output, kept, expected).is_some()
}
fn refresh_checked(output: &Path, kept: &Path, expected: CacheOutputIdentity) -> Option<()> {
    let digest = expected.digest()?;
    if read::<36>(&side(kept, ".digest"))? != record(expected)? {
        return None;
    }
    let source = open(output)?;
    let snapshot = open(kept)?;
    let before = source.metadata().ok()?;
    let old = snapshot.metadata().ok()?;
    if before.len() < MIN_SIZE
        || before.len() != old.len()
        || old.nlink() != 1
        || (before.dev(), before.ino()) == (old.dev(), old.ino())
        || !supported(&source)
        || !supported(&snapshot)
        || !source_matches(&source, expected)
        || read::<40>(&side(kept, ".stamp"))? != cookie(&old)
    {
        return None;
    }
    let mut descriptor = [0; 20];
    source
        .read_exact_at(&mut descriptor, digest.build_id_at()?)
        .ok()?;
    if descriptor != digest.bytes() {
        return None;
    }
    // Hints never certify equality. Invalidate before metadata writes,
    // then capture the identity that must remain stable through a complete hash.
    std::fs::remove_file(side(kept, ".stamp")).ok()?;
    snapshot.set_permissions(before.permissions()).ok()?;
    snapshot.set_modified(before.modified().ok()?).ok()?;
    let stable = snapshot.metadata().ok()?;
    if !precise(&stable) || hash(&snapshot, before.len(), digest)? != digest.bytes() {
        return None;
    }
    seal(&source, &snapshot, expected, cookie(&stable), kept)?;
    Some(())
}
fn seal(
    source: &File,
    snapshot: &File,
    expected: CacheOutputIdentity,
    stable: [u8; 40],
    kept: &Path,
) -> Option<()> {
    if !source_matches(source, expected)
        || cookie(&snapshot.metadata().ok()?) != stable
        || cookie(&open(kept)?.metadata().ok()?) != stable
    {
        return None;
    }
    // Seal the captured identity, never a fresh stat that could bless an edit.
    bald_atomic_write::replace(&side(kept, ".stamp"), &stable).ok()
}

#[cfg(test)]
mod tests;

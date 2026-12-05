//! A copy of an incremental link's output, kept beside its relink cache.
//!
//! rustc deletes its output before every link, so that a hard link cargo
//! made of it is not written through; a linker that patches its last
//! output then finds nothing to patch. The copy is a clone where the file
//! system has them, sharing the output's blocks, and the next link restores
//! it when the output is gone. On Windows it is a hard link: the output
//! keeps its identity, and a patch writes through to the uplifted copy cargo
//! is about to replace with the same bytes anyway.

use bald_binary_read::endian::{ByteOrder, Le};
pub mod digest;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod seal;
pub mod snapshot;

use bald_input_cache_format::CacheOutputIdentity;
use bald_input_cache_state::{CacheRead, mark_output_restored, output_restored};
use std::path::{Path, PathBuf};

const HAS_CLONE_BACKEND: bool = cfg!(any(target_vendor = "apple", windows, target_os = "linux"));

/// Where the copy of the output a cache describes is kept.
pub fn path_beside(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".output")
}

#[cfg(target_vendor = "apple")]
fn clone(from: &Path, to: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let (Ok(from), Ok(to)) =
        (std::ffi::CString::new(from.as_os_str().as_bytes()), std::ffi::CString::new(to.as_os_str().as_bytes()))
    else {
        return false;
    };
    // SAFETY: two NUL-terminated paths; clonefile reads them and copies
    // the file, its attributes included, sharing its blocks.
    unsafe { libc::clonefile(from.as_ptr(), to.as_ptr(), 0) == 0 }
}

#[cfg(windows)]
fn clone(from: &Path, to: &Path) -> bool {
    std::fs::hard_link(from, to).is_ok()
}

#[cfg(target_os = "linux")]
fn clone(from: &Path, to: &Path) -> bool {
    clone_sealed(from, to, None, &[], false)
}

/// An independent copy keeping the source's modification time: the kept
/// copy's own stamp then guards it like any other. `seal` is the content
/// seal the link that released `from` published for it.
#[cfg(target_os = "linux")]
fn clone_sealed(
    from: &Path,
    to: &Path,
    seal: Option<CacheOutputIdentity>,
    unwritten: &[(u64, u64)],
    links: bool,
) -> bool {
    let copied = linux::copy(from, to, seal, unwritten, links);
    if copied.is_err() {
        let _ = std::fs::remove_file(to);
    }
    copied.is_ok()
}

/// Only Linux captures a published seal; elsewhere the copy needs none.
#[cfg(not(target_os = "linux"))]
fn clone_sealed(
    from: &Path,
    to: &Path,
    _seal: Option<CacheOutputIdentity>,
    _unwritten: &[(u64, u64)],
    _links: bool,
) -> bool {
    clone(from, to)
}

#[cfg(not(any(target_vendor = "apple", windows, target_os = "linux")))]
fn clone(_from: &Path, _to: &Path) -> bool {
    false
}

/// Whether a link's direct inputs are rustc's: its per-link temporary
/// directory or codegen-unit objects. rustc deletes its output before every
/// link, so only these links need a kept copy to relink from.
pub fn driven_by_rustc<'a>(mut inputs: impl Iterator<Item = &'a str>) -> bool {
    inputs.any(|path| matches!(bald_input_name::stable_input_name(path), std::borrow::Cow::Owned(_)))
}

/// The kept copy's stamp: its size, mtime, inode, device and ctime as
/// cloned. Size and mtime alone survive an in-place edit that puts the
/// mtime back; the ctime does not (Windows has none: there the copy is a
/// hard link of the output, whose own identity the cache checks).
fn stamp(path: &Path) -> Option<[u8; 40]> {
    let metadata = std::fs::metadata(path).ok().filter(std::fs::Metadata::is_file)?;
    Some(metadata_stamp(&metadata))
}

fn metadata_stamp(metadata: &std::fs::Metadata) -> [u8; 40] {
    let identity = bald_input_name::metadata_identity(metadata);
    let mut bytes = [0u8; 40];
    for (i, value) in
        [identity.size, identity.mtime_ns, identity.inode, identity.device, bald_input_name::change_time_ns(metadata)]
            .into_iter()
            .enumerate()
    {
        Le::put_at::<u64>(&mut bytes, i * 8, value);
    }
    bytes
}

fn stamp_path(kept: &Path) -> PathBuf {
    let mut path = kept.as_os_str().to_owned();
    path.push(".stamp");
    PathBuf::from(path)
}

/// Copy `output` to `kept` and record the copy's stamp beside it.
/// `links`: the source may gain hard links (and so a new ctime) meanwhile.
fn keep(output: &Path, kept: &Path, seal: Option<CacheOutputIdentity>, unwritten: &[(u64, u64)], links: bool) {
    // A null link leaves the output, or the copy restored from `kept`, as
    // it was; only Windows' hard link is free to remake.
    let identity = |path: &Path| bald_input_cache_io::stat_path(path).map(|(_, id)| (id.size, id.mtime_ns));
    if !cfg!(windows) && intact(kept) && identity(kept).is_some_and(|id| identity(output) == Some(id)) {
        return;
    }
    let stamp_at = stamp_path(kept);
    let _ = std::fs::remove_file(&stamp_at);
    let _ = std::fs::remove_file(kept);
    if clone_sealed(output, kept, seal, unwritten, links)
        && !cfg!(windows)
        && stamp(kept).is_none_or(|bytes| std::fs::write(&stamp_at, bytes).is_err())
    {
        let _ = std::fs::remove_file(kept);
    }
}

/// Whether `kept` is still the copy `keep` made. On Windows the copy is a
/// hard link that every touch of the output moves too, and the cache's own
/// checks are what prove it.
fn intact(kept: &Path) -> bool {
    cfg!(windows) || {
        stamp(kept)
            .is_some_and(|now| bald_input_cache_io::read_regular(&stamp_path(kept)).is_ok_and(|then| then == now))
    }
}

/// Keep a copy of `output` beside `cache`, replacing any older one. Where
/// a copy would cost a full write, there is none.
pub fn retain(output: &Path, cache: &Path) {
    keep(output, &path_beside(cache), None, &[], false);
}

/// [`retain`] for an output a build tool hard-links as soon as the link is
/// done (cargo's uplift): the copy accepts a source whose ctime alone moved.
/// Size, mtime, inode and device must stay; there is no seal to check bytes.
pub fn retain_through_links(output: &Path, cache: &Path) {
    keep(output, &path_beside(cache), None, &[], true);
}

/// [`digest::retain_recorded`] as a forked link's teardown does it, with the
/// seal already read: the copy can then run beside the cache's writing.
/// `unwritten` are ranges the link left unwritten in the output, ascending.
pub fn retain_sealed(
    output: &Path,
    cache: &Path,
    seal: Option<CacheOutputIdentity>,
    unwritten: &[(u64, u64)],
    snapshot: Option<snapshot::Snapshot>,
) {
    match snapshot {
        Some(snapshot) => {
            if snapshot.retain(cache, unwritten).is_err() {
                forget(cache);
            }
        }
        None => keep(output, &path_beside(cache), seal, unwritten, false),
    }
}

/// Record the published output before releasing rustc/Cargo. Without a
/// content digest, a forked ELF link tries to snapshot the bytes now.
pub fn published(cache: bald_input_cache_state::CacheCommit<'_>, releasing: bool) -> Option<snapshot::Snapshot> {
    #[cfg(target_os = "linux")]
    {
        seal::published(cache, releasing)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cache, releasing);
        None
    }
}

/// Put the kept copy back at `output`, which must be gone, if it is the
/// output the cache describes. Windows retains a hard link, so its file
/// identity must still be the recorded output's; clonefile copies on Apple
/// platforms instead have their own sealed stamp.
pub fn restore(output: &Path, cache: &Path, expected: bald_input_name::MetadataIdentity) -> bool {
    // Without a clone backend, none of the restoration probes can succeed.
    if !HAS_CLONE_BACKEND {
        return false;
    }
    if std::fs::symlink_metadata(output).is_ok() {
        return false;
    }
    let kept = path_beside(cache);
    let Some((metadata, identity)) = bald_input_cache_io::stat_path(&kept) else {
        return false;
    };
    metadata.is_file()
        && identity.size == expected.size
        && identity.mtime_ns == expected.mtime_ns
        && (!cfg!(windows) || identity == expected)
        && intact(&kept)
        && put_back(&kept, output)
}

/// `restore`, remembered in `link`'s cache session for `restored`.
pub fn restore_in_link(
    link: CacheRead<'_>,
    output: &Path,
    cache: &Path,
    expected: bald_input_name::MetadataIdentity,
) -> bool {
    let restored = restore(output, cache, expected);
    if restored {
        mark_output_restored(link);
    }
    restored
}

/// Whether this link restored `output`: a later proof in the same link then
/// knows the file there is the cached output, though a copy of it. Another
/// link in this process, even for the same output, does not.
pub fn restored(link: CacheRead<'_>, output: &Path) -> bool {
    output_restored(link, output)
}

/// Restore `kept` at `output`. Linux moves it there rather than copy the
/// whole output on the caller's path; the output then has one link, so a
/// full link may still rewrite it in place, and the deferred retain makes
/// the next copy.
#[cfg(target_os = "linux")]
fn put_back(kept: &Path, output: &Path) -> bool {
    bald_retained_build_id::forget(kept);
    let _ = std::fs::remove_file(stamp_path(kept));
    std::fs::rename(kept, output).is_ok() || clone(kept, output)
}

#[cfg(not(target_os = "linux"))]
fn put_back(kept: &Path, output: &Path) -> bool {
    clone(kept, output)
}

/// Put the kept copy at `output`, which is gone, for a full link to write
/// over, whatever it holds: its pages are in memory, where a fresh file's
/// are yet to be made. rustc deletes its output before every link, and a
/// link no relink serves (another command line, another linker) then wrote
/// a 3 GB image in 1.4 s that it writes over a kept one in 0.9.
pub fn recycle(output: &Path, cache: &Path) -> bool {
    let kept = path_beside(cache);
    let regular = |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file());
    if !cfg!(target_os = "linux") || std::fs::symlink_metadata(output).is_ok() || !regular(&kept) {
        return false;
    }
    #[cfg(target_os = "linux")]
    bald_retained_build_id::forget(&kept);
    let _ = std::fs::remove_file(stamp_path(&kept));
    std::fs::rename(&kept, output).is_ok()
}

/// Drop the kept copy, when the cache it belongs to is no longer good.
pub fn forget(cache: &Path) {
    let kept = path_beside(cache);
    #[cfg(target_os = "linux")]
    let _ = std::fs::remove_file(bald_output_spare::beside(&kept));
    #[cfg(target_os = "linux")]
    bald_retained_build_id::forget(&kept);
    let _ = std::fs::remove_file(stamp_path(&kept));
    let _ = std::fs::remove_file(kept);
}

/// Keep a copy of a side output, such as a PDB, beside `cache` under `suffix`.
pub fn retain_side(output: &Path, cache: &Path, suffix: &str) {
    keep(output, &bald_input_cache_io::side_file(cache, suffix), None, &[], false);
}

/// Put a side output's kept copy back at `output` if it is gone. The caller
/// proves the result is the side output it recorded before using it.
pub fn restore_side(output: &Path, cache: &Path, suffix: &str) -> bool {
    if !HAS_CLONE_BACKEND {
        return false;
    }
    let kept = bald_input_cache_io::side_file(cache, suffix);
    std::fs::symlink_metadata(output).is_err() && intact(&kept) && clone(&kept, output)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn an_edit_that_restores_the_mtime_is_not_intact() {
        let dir = std::env::temp_dir().join(format!("bald-retain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let kept = dir.join("kept");
        std::fs::write(&kept, b"the output as linked").unwrap();
        std::fs::write(stamp_path(&kept), stamp(&kept).unwrap()).unwrap();
        assert!(intact(&kept));
        let mtime = std::fs::metadata(&kept).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&kept, b"the output as edited").unwrap();
        let file = std::fs::File::options().write(true).open(&kept).unwrap();
        file.set_modified(mtime).unwrap();
        drop(file);
        assert!(!intact(&kept));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

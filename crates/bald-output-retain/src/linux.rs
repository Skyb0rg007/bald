//! Retain sparse image extents without writing their reserved zero-filled gaps.
use bald_input_cache_format::CacheOutputIdentity;
use std::fs::{File, Metadata};
use std::io::{self, Seek as _};
use std::os::fd::AsRawFd as _;
use std::path::Path;

const SPARSE_ABOVE: u64 = 16 << 20;

/// Copy `from` to `to`; `expected` is the seal its link published for it.
/// `extents` without the page-whole parts of `unwritten`, ascending ranges
/// the source holds only zeros in: the copy leaves them as holes.
fn written(extents: Vec<(u64, u64)>, unwritten: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut kept = Vec::with_capacity(extents.len() + unwritten.len());
    for (mut start, end) in extents {
        for &(from, to) in unwritten {
            let (from, to) = (from.next_multiple_of(4096), to & !4095);
            if from < to && from < end && start < to {
                if start < from {
                    kept.push((start, from));
                }
                start = to;
            }
        }
        if start < end {
            kept.push((start, end));
        }
    }
    kept
}

pub(super) fn copy(
    from: &Path,
    to: &Path,
    expected: Option<CacheOutputIdentity>,
    unwritten: &[(u64, u64)],
    links: bool,
) -> io::Result<()> {
    let source = File::open(from)?;
    let before = source.metadata()?;
    if !before.is_file() {
        return Err(io::Error::other("output is not a regular file"));
    }
    let modified = before.modified()?;
    let has_digest = expected.and_then(|seal| seal.digest()).is_some();
    if !has_digest
        && expected
            .is_some_and(|seal| seal != CacheOutputIdentity::of(&before, bald_input_name::metadata_identity(&before)))
    {
        return Err(io::Error::other("published output changed before retention"));
    }
    let copy_dense = || {
        // Use the descriptor already checked, including for the kernel's
        // copy_file_range fast path. The published name can be replaced.
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut destination = File::options().write(true).create(true).truncate(true).mode(0o600).open(to)?;
        io::copy(&mut &source, &mut destination)?;
        verify(&source, &destination, &before, expected, links)?;
        destination.set_permissions(before.permissions())?;
        destination.set_modified(modified)
    };
    if !has_digest && before.len() < SPARSE_ABOVE {
        return copy_dense();
    }
    let len = before.len();
    let extents = written(data_extents(&source, len), unwritten);
    (&mut &source).rewind()?; // Probing moved the offset; a dense copy reads from it.
    if !has_digest && extents.as_slice() == [(0, len)] {
        return copy_dense();
    }
    // The file the output before this one was, written over: a third of
    // what a new file costs (`bald_output_spare`). A forked link's parent
    // has gone, and cargo drops its name for the old output about now.
    let spare = bald_output_spare::beside(to);
    if let Some(file) = claim_spare(&spare, &source, len) {
        // Only what the patch changed, where the link's record of the
        // output's digests tells that from what the file has.
        let id = expected.and_then(|seal| seal.digest()).and_then(|id| Some((id.build_id_at()? as usize, id.bytes())));
        let same = id.and_then(|(at, id)| bald_build_id_ledger::same(&to.with_extension(""), len as usize, (at, &id)));
        let piece = bald_build_id_ledger::PIECE;
        let mended = same.is_some_and(|same| bald_output_spare::mend(&source, &file, len, piece, &same).is_ok());
        let filled = (if mended { Ok(()) } else { bald_output_spare::fill(&source, &file, &extents, len) })
            .and_then(|()| verify(&source, &file, &before, expected, links))
            .and_then(|()| file.set_permissions(before.permissions()))
            .and_then(|()| file.set_modified(modified));
        drop(file);
        if filled.is_ok() && std::fs::rename(&spare, to).is_ok() {
            bald_output_spare::name(from, &spare);
            return Ok(());
        }
    }
    let _ = std::fs::remove_file(&spare);
    let result = bald_atomic_write::replace_with(to, |destination| {
        // Preserve cheap extent sharing on file systems with reflinks.
        if reflink(&source, destination).is_err() {
            // One thread: buffered writes to one file take its lock in turn,
            // and four threads copied no faster.
            for &(start, end) in &extents {
                copy_extent(&source, destination, start, end)?;
            }
            destination.set_len(before.len())?;
        }
        // A consumer may strip the released output. Kernel reads return errors
        // on truncation; never map that mutable source or certify a torn copy.
        verify(&source, destination, &before, expected, links)?;
        destination.set_permissions(before.permissions())?;
        destination.set_modified(modified)
    });
    if result.is_ok() && len >= bald_output_spare::LEAST {
        bald_output_spare::name(from, &spare);
    }
    if result.as_ref().is_err_and(|error| {
        matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EXDEV | libc::ENOSYS | libc::EOPNOTSUPP))
    }) {
        // Some kernels/file systems lack copy_file_range. Keep the ordinary
        // copy backend, whose own fallback can still retain this output.
        bald_atomic_write::replace_with(to, |destination| {
            // Read the same descriptor whose generation was captured above:
            // reopening the published path could read a different inode.
            let mut reader = &source;
            reader.rewind()?;
            io::copy(&mut reader, destination)?;
            verify(&source, destination, &before, expected, links)?;
            destination.set_permissions(before.permissions())?;
            destination.set_modified(modified)
        })
    } else {
        result
    }
}

pub(super) fn reflink(source: &File, destination: &File) -> io::Result<()> {
    // SAFETY: FICLONE takes two valid file descriptors and no pointers.
    if unsafe { libc::ioctl(destination.as_raw_fd(), libc::FICLONE, source.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The previous output's file at `spare`, to write over, when a copy of
/// `len` bytes is worth it and nobody else can have that file.
pub(super) fn claim_spare(spare: &Path, source: &File, len: u64) -> Option<File> {
    let wait = std::time::Duration::from_millis(if bald_input_cache_io::output_digest::forked() { 250 } else { 0 });
    (len >= bald_output_spare::LEAST).then(|| bald_output_spare::claim(spare, source, wait)).flatten()
}

/// Write `source`'s written bytes over a claimed spare.
pub(super) fn fill_spare(source: &File, spare: &File, len: u64, unwritten: &[(u64, u64)]) -> io::Result<()> {
    bald_output_spare::fill(source, spare, &written(data_extents(source, len), unwritten), len)
}

pub(super) fn copy_guarded(source: &File, destination: &File, len: u64, unwritten: &[(u64, u64)]) -> io::Result<()> {
    if reflink(source, destination).is_ok() {
        return Ok(());
    }
    let extents = written(data_extents(source, len), unwritten);
    for &(start, end) in &extents {
        if let Err(error) = copy_extent(source, destination, start, end) {
            if matches!(error.raw_os_error(), Some(libc::EXDEV | libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)) {
                return bald_output_spare::fill(source, destination, &extents, len);
            }
            return Err(error);
        }
    }
    destination.set_len(len)
}

fn verify(
    source: &File,
    destination: &File,
    before: &Metadata,
    expected: Option<CacheOutputIdentity>,
    links: bool,
) -> io::Result<()> {
    if crate::seal::verifies(before, &source.metadata()?, destination, expected, links) {
        Ok(())
    } else {
        Err(io::Error::other("output changed while retaining it"))
    }
}

/// SEEK_DATA may conservatively report holes as data. Unsupported queries use
/// a dense copy; an ENXIO from SEEK_DATA means the rest is a hole.
fn data_extents(file: &File, len: u64) -> Vec<(u64, u64)> {
    let query = |at: u64, kind| {
        let offset = libc::off64_t::try_from(at).ok()?;
        // SAFETY: lseek changes only this private handle's cursor. Copy uses explicit offsets.
        let result = unsafe { libc::lseek64(file.as_raw_fd(), offset, kind) };
        (result >= 0).then_some(result as u64)
    };
    let mut extents = Vec::new();
    let mut at = 0;
    while at < len {
        let Some(start) = query(at, libc::SEEK_DATA) else {
            if io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO) {
                return extents;
            }
            return vec![(0, len)];
        };
        let Some(end) = query(start, libc::SEEK_HOLE).filter(|&end| end > start) else {
            return vec![(0, len)];
        };
        extents.push((start.min(len), end.min(len)));
        at = end;
    }
    extents
}

fn copy_extent(source: &File, destination: &File, start: u64, end: u64) -> io::Result<()> {
    let mut input = libc::loff_t::try_from(start).map_err(io::Error::other)?;
    let mut output = input;
    let mut remaining = end - start;
    while remaining != 0 {
        // SAFETY: live file descriptors and pointers to independent scalar
        // offsets; the kernel copies at most the requested extent bytes.
        let copied = unsafe {
            libc::copy_file_range(
                source.as_raw_fd(),
                &mut input,
                destination.as_raw_fd(),
                &mut output,
                remaining.min(1 << 30) as usize,
                0,
            )
        };
        if copied < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if copied == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "retained output was truncated"));
        }
        remaining -= copied as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{copy, copy_extent, data_extents};
    use std::fs::File;
    use std::os::unix::fs::{FileExt as _, MetadataExt as _, PermissionsExt as _};
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn deferred_copy_without_a_digest_checks_the_published_generation() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output");
        let kept = directory.path().join("kept");
        std::fs::write(&output, b"original").unwrap();
        let md = std::fs::metadata(&output).unwrap();
        let seal = bald_input_cache_format::CacheOutputIdentity::of(&md, bald_input_name::metadata_identity(&md));
        copy(&output, &kept, Some(seal), &[], false).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&output, b"modified").unwrap();
        File::options().write(true).open(&output).unwrap().set_modified(md.modified().unwrap()).unwrap();
        assert!(copy(&output, &kept, Some(seal), &[], false).is_err());
        assert_eq!(std::fs::read(&kept).unwrap(), b"original");
    }

    #[test]
    fn sparse_snapshots_keep_bytes_mode_time_and_independent_storage() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("output");
        let destination = directory.path().join("kept");
        let file = File::create(&source).unwrap();
        let len = 24 << 20;
        file.set_len(len).unwrap();
        for offset in [123, (8 << 20) - 3, 12 << 20, (20 << 20) + 5] {
            file.write_all_at(b"nonzero bytes crossing page boundaries", offset).unwrap();
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o751)).unwrap();
        let modified = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789);
        file.set_modified(modified).unwrap();
        let peer = directory.path().join("cargo-peer");
        std::fs::hard_link(&source, &peer).unwrap();
        copy(&source, &destination, None, &[], false).unwrap();
        let kept = std::fs::metadata(&destination).unwrap();
        assert_eq!(std::fs::read(&source).unwrap(), std::fs::read(&destination).unwrap());
        assert_eq!(kept.len(), len);
        assert_eq!(kept.permissions().mode() & 0o777, 0o751);
        assert_eq!(kept.modified().unwrap(), modified);
        assert_ne!(kept.ino(), file.metadata().unwrap().ino());
        let read = File::open(&source).unwrap();
        if data_extents(&read, len).as_slice() != [(0, len)] {
            assert!(kept.blocks() * 512 < len / 2);
        }
        // Writing either generation cannot write through Cargo's hard link.
        file.write_all_at(b"next", 123).unwrap();
        let mut bytes = [0; 4];
        File::open(&destination).unwrap().read_exact_at(&mut bytes, 123).unwrap();
        assert_eq!(&bytes, b"nonz");
        assert_eq!(std::fs::read(&source).unwrap(), std::fs::read(&peer).unwrap());
    }

    #[test]
    fn unwritten_ranges_become_holes_and_read_as_the_source_does() {
        use super::written;
        assert_eq!(written(vec![(0, 100_000)], &[(5000, 20_000), (90_000, 200_000)]), [(0, 8192), (16384, 90112)]);
        assert_eq!(written(vec![(0, 4096), (8192, 12288)], &[(0, 16384)]), []);
        assert_eq!(written(vec![(100, 200)], &[(300, 9000), (1, 5000)]), [(100, 200)]);
        let directory = tempfile::tempdir().unwrap();
        let (source, destination) = (directory.path().join("output"), directory.path().join("kept"));
        let len = 32u64 << 20;
        let mut bytes = vec![7u8; len as usize];
        let room = (3u64 << 20) + 17..(29u64 << 20) + 5;
        bytes[room.start as usize..room.end as usize].fill(0);
        std::fs::write(&source, &bytes).unwrap();
        copy(&source, &destination, None, &[(room.start, room.end)], false).unwrap();
        assert!(std::fs::read(&destination).unwrap() == bytes);
        // A clone shares every block, so its count says nothing of holes.
        let clones = super::reflink(&File::open(&source).unwrap(), &File::create(directory.path().join("p")).unwrap());
        assert!(clones.is_ok() || std::fs::metadata(&destination).unwrap().blocks() * 512 < len / 2);
    }

    #[test]
    fn an_all_hole_output_retains_its_logical_length() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("holes");
        let destination = directory.path().join("kept");
        File::create(&source).unwrap().set_len(20 << 20).unwrap();
        copy(&source, &destination, None, &[], false).unwrap();
        assert_eq!(std::fs::read(&source).unwrap(), std::fs::read(&destination).unwrap());
    }

    #[test]
    fn sparse_restorations_and_edits_preserve_the_cargo_peer() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output");
        let cache = directory.path().join("cache");
        let peer = directory.path().join("cargo-peer");
        let file = File::create(&output).unwrap();
        file.set_len(20 << 20).unwrap();
        file.write_all_at(b"previous", 123).unwrap();
        std::fs::hard_link(&output, &peer).unwrap();
        for body in [b"previous".as_slice(), b"current!"] {
            let expected = bald_input_name::metadata_identity(&std::fs::metadata(&output).unwrap());
            crate::retain(&output, &cache);
            std::fs::remove_file(&output).unwrap();
            assert!(crate::restore(&output, &cache, expected));
            let mut bytes = [0; 8];
            File::open(&output).unwrap().read_exact_at(&mut bytes, 123).unwrap();
            assert_eq!(&bytes, body);
            File::open(&peer).unwrap().read_exact_at(&mut bytes, 123).unwrap();
            assert_eq!(&bytes, b"previous");
            File::options().write(true).open(&output).unwrap().write_all_at(b"current!", 123).unwrap();
        }
    }

    #[test]
    fn truncated_sources_fail_without_reading_a_mapping() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("short");
        std::fs::write(&source, b"short").unwrap();
        let destination = File::create(directory.path().join("kept")).unwrap();
        let error = copy_extent(&File::open(source).unwrap(), &destination, 0, 8192).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn sparse_extents_above_four_gib_keep_their_offsets() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("wide");
        let destination = directory.path().join("kept");
        let offset = (1u64 << 32) + 123;
        let file = File::create(&source).unwrap();
        file.set_len(offset + 8192).unwrap();
        file.write_all_at(b"high offset", offset).unwrap();
        let file = File::open(&source).unwrap();
        // A filesystem may report holes conservatively. Do not turn this
        // offset test into a multi-gigabyte dense write on such a backend.
        let extents = data_extents(&file, file.metadata().unwrap().len());
        if extents.iter().map(|&(start, end)| end - start).sum::<u64>() > 64 << 20 {
            return;
        }
        copy(&source, &destination, None, &[], false).unwrap();
        let kept = File::open(destination).unwrap();
        assert_eq!(kept.metadata().unwrap().len(), offset + 8192);
        let mut bytes = [0; 11];
        kept.read_exact_at(&mut bytes, offset).unwrap();
        assert_eq!(&bytes, b"high offset");
        kept.read_exact_at(&mut bytes, offset - 11).unwrap();
        assert_eq!(bytes, [0; 11]);
    }
}

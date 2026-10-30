//! Writing a patch's byte ranges into the output it patches: through a
//! writable map, or with positioned writes.

use std::fs::File;
use std::io;
use std::ops::Range;

/// Batch writable faults for adjacent patch contributions. Advice preserves
/// existing bytes, including relocation fields that the patch leaves in place.
/// Call only after validating the plan and staging the output for mutation.
#[cfg(target_os = "linux")]
pub fn populate_writes(
    map: &memmap2::MmapMut,
    ranges: impl Iterator<Item = Range<usize>> + Clone,
    minimum: usize,
) {
    let ranges = ranges.filter(|r| r.start < r.end && r.end <= map.len());
    if ranges
        .clone()
        .fold(0usize, |sum, r| sum.saturating_add(r.len()))
        < minimum
    {
        return;
    }
    let mut ranges: Vec<_> = ranges.collect();
    ranges.sort_unstable_by_key(|r| r.start);
    let mut next = 0;
    while next < ranges.len() {
        let start = ranges[next].start;
        let mut end = ranges[next].end;
        next += 1;
        while next < ranges.len() && ranges[next].start <= end {
            end = end.max(ranges[next].end);
            next += 1;
        }
        if end - start >= minimum {
            populate_run(map, start..end);
        }
    }
}

#[cfg(target_os = "linux")]
fn populate_run(map: &memmap2::MmapMut, range: Range<usize>) {
    use rayon::prelude::*;
    if range.len() >= 4 << 20
        && rayon::current_thread_index().is_some()
        && rayon::current_num_threads() > 1
    {
        // Advice retains all existing bytes. Split only the proved run and
        // join before the writer borrows the mapping mutably. Mmap aligns
        // advice to the host's page size; boundary pages may be visited twice.
        let chunk = range
            .len()
            .div_ceil(rayon::current_num_threads())
            .max(1 << 20)
            .next_multiple_of(64 << 10);
        (0..range.len().div_ceil(chunk))
            .into_par_iter()
            .for_each(|i| {
                let start = range.start + i * chunk;
                let len = chunk.min(range.end - start);
                let _ = map.advise_range(memmap2::Advice::PopulateWrite, start, len);
            });
    } else {
        // Older kernels or unsupported mappings retain ordinary faults.
        let _ = map.advise_range(memmap2::Advice::PopulateWrite, range.start, range.len());
    }
}

/// Apply a patch's writes through a writable map, resizing the file to
/// `len`. Right after a full link, the system cache holds a GiB or more of
/// its dirty pages, and Windows throttles ordinary writes until they flush
/// (over half a second for a Debug clang link); mapped writes are not.
pub fn write_mapped(file: &File, writes: &[(usize, Vec<u8>)], len: Option<u64>) -> io::Result<()> {
    let old = file.metadata()?.len();
    let new = len.unwrap_or(old);
    if new > old {
        file.set_len(new)?;
    }
    let end = writes
        .iter()
        .map(|(at, bytes)| at + bytes.len())
        .max()
        .unwrap_or(0);
    if end as u64 > new {
        return Err(io::Error::other("a patch write is past the file's end"));
    }
    if end > 0 {
        // SAFETY: the commit holds the file open and has checked its
        // identity; this process is its only writer for the commit.
        let mut map = unsafe { memmap2::MmapOptions::new().len(end).map_mut(file) }?;
        for (at, bytes) in writes {
            map[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
    }
    if new < old {
        file.set_len(new)?;
    }
    Ok(())
}

/// Write each `(offset, bytes)` of `writes` into `file` in order, a later
/// write winning where two overlap, then set its length to `len` if given.
/// Returns the ranges written. On Linux a run of adjacent writes goes out
/// as one vectored write, without copying the run together first.
pub fn write_ranges<'a>(
    file: &File,
    writes: impl IntoIterator<Item = (u64, &'a [u8])>,
    len: Option<u64>,
) -> io::Result<Vec<Range<usize>>> {
    let writes: Vec<(u64, &[u8])> = (writes.into_iter())
        .filter(|(_, bytes)| !bytes.is_empty())
        .collect();
    let dirty = (writes.iter())
        .map(|&(at, bytes)| at as usize..at as usize + bytes.len())
        .collect();
    write_all(file, &writes)?;
    if let Some(len) = len {
        file.set_len(len)?;
    }
    Ok(dirty)
}

#[cfg(target_os = "linux")]
fn write_all(file: &File, writes: &[(u64, &[u8])]) -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    // Linux's UIO_MAXIOV.
    const MAX_IOVECS: usize = 1024;
    let mut iovecs = Vec::new();
    let mut next = 0;
    while next < writes.len() {
        let start = writes[next].0;
        let mut end = start;
        iovecs.clear();
        while let Some(&(at, bytes)) = writes.get(next)
            && at == end
            && iovecs.len() < MAX_IOVECS
        {
            iovecs.push(libc::iovec {
                iov_base: bytes.as_ptr().cast_mut().cast(),
                iov_len: bytes.len(),
            });
            end += bytes.len() as u64;
            next += 1;
        }
        if let [only] = iovecs[..] {
            // SAFETY: the iovec was built from a live slice just above.
            let bytes = unsafe { std::slice::from_raw_parts(only.iov_base.cast(), only.iov_len) };
            file.write_all_at(bytes, start)?;
        } else {
            write_vectored_all_at(file, &mut iovecs, start)?;
        }
    }
    Ok(())
}

/// `pwritev` until every byte of `iovecs` is written at `at`.
#[cfg(target_os = "linux")]
fn write_vectored_all_at(file: &File, iovecs: &mut [libc::iovec], mut at: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let mut first = 0;
    while first < iovecs.len() {
        let pending = &iovecs[first..];
        // SAFETY: each iovec names a live slice of a caller's write; the
        // kernel only reads them.
        let written = unsafe {
            libc::pwritev(
                file.as_raw_fd(),
                pending.as_ptr(),
                pending.len() as libc::c_int,
                at as libc::off_t,
            )
        };
        let mut written = match written {
            -1 => {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            0 => return Err(io::ErrorKind::WriteZero.into()),
            written => written as usize,
        };
        at += written as u64;
        while written > 0 {
            let iovec = &mut iovecs[first];
            if written < iovec.iov_len {
                // SAFETY: advancing within the iovec's own slice.
                iovec.iov_base = unsafe { iovec.iov_base.cast::<u8>().add(written) }.cast();
                iovec.iov_len -= written;
                written = 0;
            } else {
                written -= iovec.iov_len;
                first += 1;
            }
        }
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn write_all(file: &File, writes: &[(u64, &[u8])]) -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    writes
        .iter()
        .try_for_each(|&(at, bytes)| file.write_all_at(bytes, at))
}

/// Without positioned writes the patch owns this output's cursor: restore
/// it even when a write fails.
#[cfg(not(unix))]
fn write_all(file: &File, writes: &[(u64, &[u8])]) -> io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut cursor = file;
    let original = cursor.stream_position()?;
    let result = writes.iter().try_for_each(|&(at, bytes)| {
        cursor.seek(SeekFrom::Start(at))?;
        cursor.write_all(bytes)
    });
    let restored = cursor.seek(SeekFrom::Start(original));
    result?;
    restored.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::write_ranges;

    #[test]
    fn ranges_land_in_order_and_resize() {
        let named = tempfile::NamedTempFile::new().unwrap();
        let file = named.as_file();
        file.set_len(64).unwrap();
        let a = [1u8; 8];
        let b = [2u8; 8];
        let c = [3u8; 4];
        let many: Vec<[u8; 1]> = (0..2000).map(|i| [i as u8]).collect();
        let mut writes: Vec<(u64, &[u8])> = vec![(8, &a), (16, &b), (12, &c), (40, &[])];
        writes.extend((0..2000).map(|i| (100 + i as u64, &many[i][..])));
        let dirty = write_ranges(file, writes, Some(3000)).unwrap();
        assert_eq!(dirty[..3], [8..16, 16..24, 12..16]);
        assert_eq!(dirty.len(), 2003);
        let bytes = std::fs::read(named.path()).unwrap();
        assert_eq!(bytes.len(), 3000);
        assert_eq!(&bytes[8..12], &[1; 4]);
        assert_eq!(&bytes[12..16], &[3; 4]);
        assert_eq!(&bytes[16..24], &[2; 8]);
        assert!((0..2000).all(|i| bytes[100 + i] == i as u8));
    }

    #[test]
    fn ranges_keep_untouched_bytes_and_the_callers_cursor() {
        use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[1; 64]).unwrap();
        file.seek(SeekFrom::Start(7)).unwrap();
        let dirty = write_ranges(
            &file,
            [(8, &[2; 8][..]), (24, &[3; 8][..]), (32, &[4; 5][..])],
            Some(37),
        )
        .unwrap();
        assert_eq!(file.stream_position().unwrap(), 7);
        assert_eq!(dirty, vec![8..16, 24..32, 32..37]);
        file.rewind().unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 37);
        assert_eq!(&bytes[..8], &[1; 8]);
        assert_eq!(&bytes[8..16], &[2; 8]);
        assert_eq!(&bytes[16..24], &[1; 8]);
        assert_eq!(&bytes[24..32], &[3; 8]);
        assert_eq!(&bytes[32..], &[4; 5]);
    }
}

//! Prepared copy-on-write files, owned until an output transaction adopts them.
pub mod cleanup;
#[cfg(target_os = "macos")]
mod dense;

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

pub struct Ready {
    file: Option<File>,
    path: PathBuf,
    _staging: Option<bald_output_stage::staging::Staging>,
}

impl Ready {
    pub fn file(&self) -> &File {
        self.file.as_ref().expect("unconsumed clone")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The caller now owns publication and cleanup of this file.
    pub fn into_file(mut self) -> File {
        self.file.take().expect("unconsumed clone")
    }
}

impl Drop for Ready {
    fn drop(&mut self) {
        if let Some(file) = &self.file {
            let identity = |metadata: io::Result<std::fs::Metadata>| {
                metadata
                    .ok()
                    .and_then(|md| bald_output_stage::file_identity(file, &md))
            };
            if identity(file.metadata()).is_some()
                && identity(file.metadata()) == identity(std::fs::symlink_metadata(&self.path))
            {
                let _ = std::fs::remove_file(&self.path);
            }
            bald_output_stage::cleanup::forget(&self.path);
        }
    }
}

/// Prepare a fresh inode. Small executables copy sequentially: scattered APFS
/// COW faults cost more than copying their bytes. Larger files and side artifacts
/// share their blocks where supported; unsupported filesystems return None.
pub fn copy(source: &File, path: &Path, executable: bool) -> io::Result<Option<Ready>> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        let change = bald_output_stage::cleanup::WorkingFileGuard::new()?;
        // Bounded to 2 MiB: larger images must keep work proportional to
        // changed pages, rather than copying the entire executable.
        let len = source.metadata()?.len();
        if executable && len <= 2 << 20 {
            use std::io::Write as _;
            use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
            let file = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(bald_output_stage::output_mode(executable))
                .open(path)?;
            bald_output_stage::cleanup::remember(path);
            let ready = Ready {
                file: Some(file),
                path: path.to_owned(),
                _staging: None,
            };
            let mut bytes = vec![0; len as usize];
            source.read_exact_at(&mut bytes, 0)?;
            ready.file().write_all(&bytes)?;
            drop(change);
            return Ok(Some(ready));
        }
        // SAFETY: an owned source descriptor and a NUL-terminated destination.
        if unsafe { libc::fclonefileat(source.as_raw_fd(), libc::AT_FDCWD, name.as_ptr(), 0) } != 0
        {
            return Ok(None);
        }
        let opened = File::options().read(true).write(true).open(path);
        let file = match opened {
            Ok(file) => file,
            Err(error) => {
                let _ = std::fs::remove_file(path);
                return Err(error);
            }
        };
        bald_output_stage::cleanup::remember(path);
        drop(change);
        let ready = Ready {
            file: Some(file),
            path: path.to_owned(),
            _staging: None,
        };
        let mode = bald_output_stage::output_mode(executable);
        if ready.file().metadata()?.permissions().mode() & 0o7777 != mode {
            ready
                .file()
                .set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        Ok(Some(ready))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (source, path, executable);
        Ok(None)
    }
}

fn fresh(path: &Path, executable: bool) -> io::Result<Ready> {
    let change = bald_output_stage::cleanup::WorkingFileGuard::new()?;
    let mut options = File::options();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(bald_output_stage::output_mode(executable));
    }
    #[cfg(not(unix))]
    let _ = executable;
    let file = options.open(path)?;
    bald_output_stage::cleanup::remember(path);
    let ready = Ready {
        file: Some(file),
        path: path.to_owned(),
        _staging: None,
    };
    drop(change);
    Ok(ready)
}

pub struct Pending(Option<std::sync::mpsc::Receiver<io::Result<Option<Ready>>>>);

impl Pending {
    pub fn start(
        source: Option<&File>,
        path: PathBuf,
        executable: bool,
        staging: bald_output_stage::staging::Staging,
    ) -> io::Result<Self> {
        let source = source.map(File::try_clone).transpose()?;
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        rayon::spawn(move || {
            let result = match source {
                Some(source) => copy(&source, &path, executable),
                None => fresh(&path, executable).map(Some),
            }
            .map(|ready| {
                ready.map(|mut ready| {
                    // Keep the working name claimed until this copy is adopted or
                    // deleted, even when the original transaction drops first.
                    ready._staging = Some(staging);
                    ready
                })
            });
            let _ = send.send(result);
        });
        Ok(Self(Some(receive)))
    }

    pub fn finish(mut self) -> io::Result<Option<Ready>> {
        wait(self.0.take().expect("unconsumed clone job"))
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(receive) = self.0.take() {
            // A declined proof still waits for and removes its private clone.
            let _ = wait(receive);
        }
    }
}

fn wait(
    receive: std::sync::mpsc::Receiver<io::Result<Option<Ready>>>,
) -> io::Result<Option<Ready>> {
    loop {
        match receive.try_recv() {
            Ok(result) => return result,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err(io::Error::other("output clone worker stopped"));
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                // A one-worker pool, or several concurrent library links, must
                // be able to run queued clones while waiting for their own.
                if rayon::yield_now().is_none() {
                    std::thread::yield_now();
                }
            }
        }
    }
}

/// Apply one complete patch to an unmodified private copy of `source`, on
/// a never-executed inode. Compare through
/// the page cache before writing: a large signature mostly repeats the old
/// page hashes, and APFS must not COW those unchanged blocks.
#[cfg(target_os = "macos")]
pub fn write(file: &File, source: &File, writes: &[(u64, &[u8])], len: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    let size = usize::try_from(source.metadata()?.len()).map_err(io::Error::other)?;
    for &(at, bytes) in writes {
        if at
            .checked_add(bytes.len() as u64)
            .is_none_or(|end| end > len)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "signed patch write exceeds the image",
            ));
        }
    }
    if file.metadata()?.len() != len {
        file.set_len(len)?;
    }
    // Split references and order each page's fragments by original write
    // order, preserving last-write-wins with only two page-sized buffers.
    // SAFETY: sysconf has no pointer arguments; invalid results use 4 KiB.
    let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
        .unwrap_or(4096)
        .max(4096);
    let mut pieces = Vec::new();
    for (order, &(mut at, mut bytes)) in writes.iter().enumerate() {
        while !bytes.is_empty() {
            let base = at / page * page;
            let count = bytes.len().min((page - (at - base)) as usize);
            pieces.push((base, order, (at - base) as usize, &bytes[..count]));
            at += count as u64;
            bytes = &bytes[count..];
        }
    }
    pieces.sort_unstable_by_key(|&(base, order, _, _)| (base, order));
    let mut original = Vec::new();
    let mut patched = Vec::new();
    let mut cursor = 0;
    while cursor < pieces.len() {
        // Adjacent dirty pages share one bounded read and write buffer. Keep
        // the comparison at VM-page granularity so identical APFS blocks
        // remain shared, including unchanged pages inside a dense patch.
        let base = pieces[cursor].0;
        let mut end = (base + page).min(len);
        let mut stop = cursor + 1;
        while stop < pieces.len() {
            let next = pieces[stop].0;
            let next_end = (next + page).min(len);
            if next > end || next_end - base > 1 << 20 {
                break;
            }
            end = end.max(next_end);
            stop += 1;
        }
        original.resize((end - base) as usize, 0);
        original.fill(0);
        let present = (size as u64).saturating_sub(base).min(end - base) as usize;
        source.read_exact_at(&mut original[..present], base)?;
        patched.clone_from(&original);
        for &(at, _, within, bytes) in &pieces[cursor..stop] {
            let start = (at - base) as usize + within;
            patched[start..start + bytes.len()].copy_from_slice(bytes);
        }
        let mut run = None;
        for (index, (before, after)) in original
            .chunks(page as usize)
            .zip(patched.chunks(page as usize))
            .enumerate()
        {
            let at = index * page as usize;
            if before != after {
                run.get_or_insert(at);
            } else if let Some(start) = run.take() {
                file.write_all_at(&patched[start..at], base + start as u64)?;
            }
        }
        if let Some(start) = run {
            file.write_all_at(&patched[start..], base + start as u64)?;
        }
        cursor = stop;
    }
    Ok(())
}

/// Write changed image pages followed by their signature, retaining the
/// existing coalesced pwrite path outside Darwin. On Darwin `fresh` requires
/// an empty inode and rewrites untouched bytes from `source` as well.
#[cfg(unix)]
pub fn write_pages<'a>(
    file: &File,
    source: &File,
    pages: impl Iterator<Item = (u64, &'a [u8])>,
    signed: u64,
    signature: &'a [u8],
    fresh: bool,
    zeros: &[(u64, u64)],
) -> io::Result<Vec<std::ops::Range<usize>>> {
    #[cfg(target_os = "macos")]
    if fresh && zeros.iter().any(|&(_, end)| end > signed) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "zero range exceeds signed body",
        ));
    }
    let mut dirty = Vec::new();
    #[cfg(target_os = "macos")]
    {
        // Overlay pages can straddle the signature. Its complete final
        // bytes follow separately; truncate body pages at the code limit.
        let writes: Vec<_> = pages
            .map(|(at, bytes)| {
                (
                    at,
                    &bytes[..bytes.len().min(signed.saturating_sub(at) as usize)],
                )
            })
            .filter(|(_, bytes)| !bytes.is_empty())
            .chain(std::iter::once((signed, signature)))
            .collect();
        dirty.extend(
            writes
                .iter()
                .map(|(at, bytes)| *at as usize..*at as usize + bytes.len()),
        );
        if fresh {
            rewrite_with_zeros(
                file,
                source,
                &writes,
                signed + signature.len() as u64,
                zeros,
            )?;
        } else {
            write(file, source, &writes, signed + signature.len() as u64)?;
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        use std::os::unix::fs::FileExt as _;
        let _ = (source, fresh, zeros);
        let mut run = Vec::new();
        let mut run_start = 0;
        for (at, page) in pages {
            dirty.push(at as usize..at as usize + page.len());
            if run.is_empty() || run_start + run.len() as u64 != at || run.len() >= 8 << 20 {
                if !run.is_empty() {
                    file.write_all_at(&run, run_start)?;
                }
                run.clear();
                run_start = at;
            }
            run.extend_from_slice(page);
        }
        if !run.is_empty() {
            file.write_all_at(&run, run_start)?;
        }
        file.write_all_at(signature, signed)?;
        dirty.push(signed as usize..signed as usize + signature.len());
        file.set_len(signed + signature.len() as u64)?;
    }
    Ok(dirty)
}

/// Portable fallback for hosts without Unix positioned writes. The patch
/// owns this output's cursor; restore it even when a write fails.
pub fn write_pages_portable<'a>(
    file: &File,
    pages: impl Iterator<Item = (u64, &'a [u8])>,
    signed: u64,
    signature: &'a [u8],
) -> io::Result<Vec<std::ops::Range<usize>>> {
    use std::io::{Seek, SeekFrom, Write};
    let mut cursor = file;
    let original = cursor.stream_position()?;
    let result = (|| {
        let mut dirty = Vec::new();
        for (at, bytes) in pages.chain(std::iter::once((signed, signature))) {
            cursor.seek(SeekFrom::Start(at))?;
            cursor.write_all(bytes)?;
            dirty.push(at as usize..at as usize + bytes.len());
        }
        cursor.set_len(signed + signature.len() as u64)?;
        Ok(dirty)
    })();
    let restored = cursor.seek(SeekFrom::Start(original));
    match result {
        Ok(dirty) => {
            restored?;
            Ok(dirty)
        }
        Err(error) => Err(error),
    }
}

#[cfg(not(unix))]
pub fn write_pages<'a>(
    file: &File,
    source: &File,
    pages: impl Iterator<Item = (u64, &'a [u8])>,
    signed: u64,
    signature: &'a [u8],
    fresh: bool,
    zeros: &[(u64, u64)],
) -> io::Result<Vec<std::ops::Range<usize>>> {
    let _ = (source, fresh, zeros);
    write_pages_portable(file, pages, signed, signature)
}

/// Populate a fresh, empty inode sequentially when a dense signed patch would
/// COW most of a clone. Reads are bounded; write order remains last-wins.
#[cfg(target_os = "macos")]
pub fn rewrite(file: &File, source: &File, writes: &[(u64, &[u8])], len: u64) -> io::Result<()> {
    rewrite_with_zeros(file, source, writes, len, &[])
}

/// As `rewrite`, with sorted, disjoint ranges proved to be zero in the
/// final signed image. Only whole covered batches omit their source reads.
#[cfg(target_os = "macos")]
pub fn rewrite_with_zeros(
    file: &File,
    source: &File,
    writes: &[(u64, &[u8])],
    len: u64,
    zeros: &[(u64, u64)],
) -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    const BATCH: u64 = 1 << 20;
    let mut pieces = Vec::new();
    for (order, &(mut at, mut bytes)) in writes.iter().enumerate() {
        if at
            .checked_add(bytes.len() as u64)
            .is_none_or(|end| end > len)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "patch exceeds image",
            ));
        }
        while !bytes.is_empty() {
            let base = at / BATCH * BATCH;
            let count = bytes.len().min((BATCH - (at - base)) as usize);
            pieces.push((base, order, (at - base) as usize, &bytes[..count]));
            at += count as u64;
            bytes = &bytes[count..];
        }
    }
    pieces.sort_unstable_by_key(|&(base, order, _, _)| (base, order));
    let mut last = 0;
    for &(from, to) in zeros {
        if from > to || from < last || to > len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid verified zero range",
            ));
        }
        last = to;
    }
    let source_len = source.metadata()?.len();
    // SAFETY: the predecessor inode is read-only for this fresh rewrite and
    // remains open until every write has finished.
    let mapped = (source_len >= BATCH)
        .then(|| unsafe { memmap2::Mmap::map(source) }.ok())
        .flatten();
    let mut cursor = 0;
    let mut bytes = vec![0; BATCH.min(len) as usize];
    let zero = vec![0; bytes.len()];
    let mut zero_cursor = 0;
    for base in (0..len).step_by(BATCH as usize) {
        bytes.resize(BATCH.min(len - base) as usize, 0);
        let stop = cursor
            + pieces[cursor..]
                .iter()
                .take_while(|piece| piece.0 == base)
                .count();
        while zero_cursor < zeros.len() && zeros[zero_cursor].1 <= base {
            zero_cursor += 1;
        }
        if zeros
            .get(zero_cursor)
            .is_some_and(|&(from, to)| from <= base && base + bytes.len() as u64 <= to)
        {
            cursor = stop;
            continue;
        }
        if dense::write(file, base, &pieces[cursor..stop], &zero[..bytes.len()])? {
            cursor = stop;
            continue;
        }
        let present = source_len.saturating_sub(base).min(bytes.len() as u64) as usize;
        if cursor == stop
            && let Some(mapped) = &mapped
        {
            if present != 0 {
                let original = &mapped[base as usize..base as usize + present];
                if original != &zero[..present] {
                    file.write_all_at(original, base)?;
                }
            }
            continue;
        }
        bytes.fill(0);
        let mut covered = 0;
        for &(_, _, start, patch) in pieces[cursor..].iter().take_while(|piece| piece.0 == base) {
            if start <= covered {
                covered = covered.max(start + patch.len());
            }
        }
        if covered < bytes.len() {
            if let Some(mapped) = &mapped {
                if present != 0 {
                    bytes[..present]
                        .copy_from_slice(&mapped[base as usize..base as usize + present]);
                }
            } else {
                source.read_exact_at(&mut bytes[..present], base)?;
            }
        }
        while cursor < pieces.len() && pieces[cursor].0 == base {
            let (_, _, start, patch) = pieces[cursor];
            bytes[start..start + patch.len()].copy_from_slice(patch);
            cursor += 1;
        }
        // A fresh inode already reads as zero in unwritten ranges. Large
        // incremental reserves can stay sparse instead of allocating and
        // writing megabytes that contain no live bytes.
        if bytes.as_slice() != &zero[..bytes.len()] {
            file.write_all_at(&bytes, base)?;
        }
    }
    file.set_len(len)
}

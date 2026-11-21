#[cfg(windows)]
use bald_input_name::file_identity;
use bald_input_name::{MetadataIdentity, NoteTime, change_time_ns, changed_recently, metadata_identity, note_time};

pub mod namespace;
pub mod output_digest;

/// Whether the file's mtime can still move when its dirty pages are written
/// back. Local Linux filesystems stamp mtime at the write fault, so a
/// finished output's mtime is already final; network and FUSE filesystems
/// let the server stamp it when the data arrives. Unknown platforms are
/// assumed to behave like the latter.
pub fn mtime_moves_at_writeback(file: &std::fs::File) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor is open for the call and `stat` is writable.
        statfs_moves(|stat| unsafe { libc::fstatfs(file.as_raw_fd(), stat) })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = file;
        true
    }
}

/// [`mtime_moves_at_writeback`] for the file at `path`, without opening it:
/// an open is a round trip to a FUSE server, which drops the file's page
/// cache there.
pub fn mtime_moves_at_writeback_at(path: &std::path::Path) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return true;
        };
        // SAFETY: `path` is NUL-terminated and `stat` is writable.
        statfs_moves(|stat| unsafe { libc::statfs(path.as_ptr(), stat) })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        true
    }
}

/// Whether the filesystem that `statfs` (`fstatfs` or `statfs`, 0 on
/// success) describes moves mtime at writeback; true if it fails.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn statfs_moves(statfs: impl FnOnce(&mut libc::statfs) -> libc::c_int) -> bool {
    // SAFETY: `stat` is a plain C struct the kernel fills on success.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if statfs(&mut stat) != 0 {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        const REMOTE: [u32; 10] = [
            0x6969,      // NFS
            0xFF53_4D42, // CIFS
            0xFE53_4D42, // SMB2
            0x517B,      // SMB
            0x6573_5546, // FUSE
            0x0102_1997, // 9P
            0x00C3_6400, // Ceph
            0x5346_414F, // AFS
            0x0BD0_0BD0, // Lustre
            0x4750_4653, // GPFS
        ];
        // Every magic fits in 32 bits; `f_type`'s width varies by target.
        REMOTE.contains(&(stat.f_type as u32))
    }
    #[cfg(target_os = "macos")]
    {
        // APFS and HFS+ set a file's mtime when it is written, so only a
        // network or user-space filesystem can move it later.
        const LOCAL: [&[u8]; 2] = [b"apfs", b"hfs"];
        let name: Vec<u8> = (stat.f_fstypename.iter()).take_while(|&&byte| byte != 0).map(|&byte| byte as u8).collect();
        !LOCAL.contains(&name.as_slice())
    }
}

/// The file a relink cache keeps beside itself at `cache`, named by
/// `suffix`: the cache's path with `suffix` appended.
pub fn side_file(cache: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut path = cache.as_os_str().to_owned();
    path.push(suffix);
    path.into()
}

pub fn stat_id(md: &std::fs::Metadata) -> MetadataIdentity {
    metadata_identity(md)
}

/// Whether `metadata` and `identity` describe the output `loaded` recorded.
/// Inode and device are part of the identity, so a recreated output with a
/// copied timestamp does not match. The ctime catches an in-place edit that
/// put the mtime back (`touch -r`, a tool preserving timestamps); it is zero
/// where the platform has none. A `restored` output, the cache's validated
/// image copied to a fresh inode, matches on size and mtime alone.
pub fn is_loaded_output(
    loaded: &bald_input_cache_format::Loaded<'_>,
    metadata: &std::fs::Metadata,
    identity: MetadataIdentity,
    restored: bool,
) -> bool {
    let same_file = restored
        || ((identity.inode, identity.device) == (loaded.out_ino, loaded.out_dev)
            && change_time_ns(metadata) == loaded.out_ctime_ns);
    same_file && (identity.size, identity.mtime_ns) == (loaded.out_size, loaded.out_mtime_ns)
}

pub fn stat_file(file: &std::fs::File) -> Option<MetadataIdentity> {
    stat_file_timed(file).map(|(identity, _)| identity)
}

/// Open a loaded cache for in-place updates, but only while `path` still
/// names the file that was loaded (`loaded`'s device and inode). A cache
/// renamed over it since, by another link of this output or one sharing the
/// cache, has its fields elsewhere: writing the old offsets would corrupt it.
/// The check is on the opened descriptor, so a later rename cannot redirect
/// the writes.
pub fn open_loaded_cache(path: &std::path::Path, loaded: MetadataIdentity) -> Option<std::fs::File> {
    let file = std::fs::OpenOptions::new().read(true).write(true).open(path).ok()?;
    let now = stat_file(&file)?;
    (now.device == loaded.device && now.inode == loaded.inode).then_some(file)
}

/// `stat_file`, with the timestamps a relink cache records from the same stat.
/// A racy stat (see `changed_recently`) records a zero stamp, as a full
/// link's notes do: a same-size rewrite in the same timestamp tick would
/// leave the times as read, and the next link must prove the content.
pub(crate) fn stat_file_timed(file: &std::fs::File) -> Option<(MetadataIdentity, NoteTime)> {
    let (metadata, identity) = stat_file_with_metadata(file)?;
    let time = note_time(&metadata);
    let stamp = if changed_recently(&metadata) { 0 } else { time.stamp };
    Some((identity, NoteTime { stamp, ..time }))
}

/// Strong handle identity and its original metadata from one stat. Callers
/// can retain unsanitized times without adding a second filesystem query.
pub fn stat_file_with_metadata(file: &std::fs::File) -> Option<(std::fs::Metadata, MetadataIdentity)> {
    let metadata = file.metadata().ok()?;
    #[cfg(unix)]
    let identity = stat_id(&metadata);
    #[cfg(windows)]
    let identity = file_identity(file, &metadata)?;
    Some((metadata, identity))
}

pub fn stat_path(path: &std::path::Path) -> Option<(std::fs::Metadata, MetadataIdentity)> {
    #[cfg(unix)]
    {
        let metadata = std::fs::metadata(path).ok()?;
        let identity = stat_id(&metadata);
        Some((metadata, identity))
    }
    #[cfg(windows)]
    {
        let file = std::fs::File::open(path).ok()?;
        let metadata = file.metadata().ok()?;
        let identity = file_identity(&file, &metadata)?;
        Some((metadata, identity))
    }
}

/// Open a file kept beside the relink cache for reading (and writing, if
/// `write`), if it is a regular file. Opening or reading a FIFO there would
/// wait for a writer that never comes, so the open does not wait and
/// anything but a file is refused.
pub fn open_regular(path: &std::path::Path, write: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(write);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path)?;
    if file.metadata()?.is_file() { Ok(file) } else { Err(std::io::Error::other("not a regular file")) }
}

/// [`open_regular`]'s file, read whole.
pub fn read_regular(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut open_regular(path, false)?, &mut bytes)?;
    Ok(bytes)
}

#[inline]
pub fn write_at(file: &std::fs::File, bytes: &[u8], offset: u64) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_at(bytes, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_write(bytes, offset)
    }
}

/// Fill `bytes` from `offset`, on every platform.
pub fn read_exact_at(file: &std::fs::File, mut bytes: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    while !bytes.is_empty() {
        #[cfg(unix)]
        let read = std::os::unix::fs::FileExt::read_at(file, bytes, offset);
        #[cfg(windows)]
        let read = std::os::windows::fs::FileExt::seek_read(file, bytes, offset);
        match read {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                bytes = &mut bytes[n..];
                offset += n as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Write all of `bytes` at `offset`, on every platform.
pub fn write_all_at(file: &std::fs::File, mut bytes: &[u8], mut offset: u64) -> std::io::Result<()> {
    while !bytes.is_empty() {
        match write_at(file, bytes, offset) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                bytes = &bytes[n..];
                offset += n as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn touch_modified(path: &std::path::Path) -> std::io::Result<()> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "output path contains an interior NUL"))?;
    // UTIME_NOW uses the kernel's coarse filesystem clock on some systems.
    // An immediate same-length write can then retain exactly that timestamp
    // and pass the cached output proof. Explicit wall time preserves the
    // filesystem's nanosecond precision instead of its clock-tick precision.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(std::io::Error::other)?;
    let times = [
        libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
        libc::timespec {
            tv_sec: now.as_secs().try_into().map_err(std::io::Error::other)?,
            tv_nsec: now.subsec_nanos().into(),
        },
    ];
    if unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
pub fn touch_modified(path: &std::path::Path) -> std::io::Result<()> {
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    let times = std::fs::FileTimes::new().set_modified(std::time::SystemTime::now());
    file.set_times(times)
}

/// Read one large-batch patch candidate while proving that the opened file did
/// not change under us. The verified times can then be committed directly;
/// re-statting every patched path after the parallel proof would serialize the
/// batch again and could accidentally record a replacement we never read.
#[inline(never)]
pub fn read_stable_patch_candidate(
    path: &str,
    before: MetadataIdentity,
    max_bytes: u64,
) -> Option<(Vec<u8>, NoteTime)> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    if before.size > max_bytes {
        return None;
    }
    let expected = usize::try_from(before.size).ok()?;
    let data = read_candidate_bytes(&mut file, expected)?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra).ok()? != 0 {
        return None;
    }
    let (after, time) = stat_file_timed(&file)?;
    if before != after {
        return None;
    }
    Some((data, time))
}

/// [`read_stable_patch_candidate`] for a caller that keeps none of the
/// bytes: each piece read into `piece` is given to `each` in order.
pub fn scan_stable_patch_candidate(
    path: &str,
    before: MetadataIdentity,
    piece: &mut [u8],
    mut each: impl FnMut(&[u8]),
) -> Option<NoteTime> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut left = before.size;
    loop {
        match file.read(piece) {
            // The file ends where it was said to, and not before.
            Ok(0) if left == 0 => break,
            Ok(count) if count as u64 <= left && count != 0 => {
                each(&piece[..count]);
                left -= count as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            _ => return None,
        }
    }
    let (after, time) = stat_file_timed(&file)?;
    (before == after).then_some(time)
}

#[cfg(unix)]
fn read_candidate_bytes(file: &mut std::fs::File, expected: usize) -> Option<Vec<u8>> {
    use std::os::fd::AsRawFd;
    let mut data = Vec::<u8>::with_capacity(expected);
    while data.len() < expected {
        let remaining = expected - data.len();
        let spare = &mut data.spare_capacity_mut()[..remaining];
        // SAFETY: spare is writable, uninitialized capacity owned by data.
        // read initializes only the prefix whose length it returns.
        let count = unsafe { libc::read(file.as_raw_fd(), spare.as_mut_ptr().cast(), spare.len()) };
        if count < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        let count = count as usize;
        if count == 0 || count > remaining {
            return None;
        }
        // SAFETY: the old prefix and exactly count new bytes are initialized;
        // count <= remaining bounds the new length by expected and capacity.
        unsafe { data.set_len(data.len() + count) };
    }
    Some(data)
}

#[cfg(not(unix))]
fn read_candidate_bytes(file: &mut std::fs::File, expected: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut data = Vec::with_capacity(expected);
    file.take(expected as u64).read_to_end(&mut data).ok()?;
    (data.len() == expected).then_some(data)
}

/// Open a patch candidate too large to read (the caller maps it), proving
/// it is the file `before` describes, with the times to record for it:
/// as `read_stable_patch_candidate`'s, a racy stat's carry no stamp.
pub fn open_stable_patch_candidate(path: &str, before: MetadataIdentity) -> Option<(std::fs::File, NoteTime)> {
    let file = std::fs::File::open(path).ok()?;
    let (after, time) = stat_file_timed(&file)?;
    (before == after).then_some((file, time))
}

/// Whether an input is gone since the link read it. What the link mapped or
/// read still holds the bytes it linked: deleting a file does not change
/// them, and rustc deletes its objects as soon as the link returns, often
/// before the lingering child has recorded them.
pub fn vanished(path: impl AsRef<std::path::Path>) -> bool {
    std::fs::metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// Read a size-checked identity for the bytes an input cache consumed.
pub fn time_now(path: impl AsRef<std::path::Path>, size: u64) -> Option<NoteTime> {
    let metadata = std::fs::metadata(path).ok()?;
    (metadata.len() == size).then(|| note_time(&metadata))
}

#[cfg(test)]
mod stable_read_tests {
    use super::{
        open_loaded_cache, open_stable_patch_candidate, read_stable_patch_candidate, stat_file, touch_modified,
    };

    #[test]
    #[cfg(unix)]
    fn known_size_buffer_handles_partial_reads_and_early_eof() {
        use std::io::Write;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        for expected in [8, 9] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            let worker = std::thread::spawn(move || {
                for bytes in [&b"ab"[..], &b"cde"[..], &b"fgh"[..]] {
                    writer.write_all(bytes).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            });
            let mut file = std::fs::File::from(OwnedFd::from(reader));
            let data = super::read_candidate_bytes(&mut file, expected);
            if expected == 8 {
                assert_eq!(data.as_deref(), Some(&b"abcdefgh"[..]));
            } else {
                assert!(data.is_none());
            }
            worker.join().unwrap();
        }
    }

    /// A candidate scanned in pieces is all of the file it was said to be,
    /// in order, or nothing.
    #[test]
    fn a_scanned_patch_candidate_is_the_whole_file_or_none() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("object");
        let bytes: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let name = path.to_str().unwrap();
        let before = stat_file(&std::fs::File::open(&path).unwrap()).unwrap();
        for piece in [1, 4096, 10_000, 65_536] {
            let (mut storage, mut seen) = (vec![0; piece], Vec::<u8>::new());
            let time = super::scan_stable_patch_candidate(name, before, &mut storage, |bytes| seen.extend(bytes));
            assert!(time.is_some() && seen == bytes, "{piece}");
        }
        let mut storage = vec![0; 4096];
        for size in [before.size - 1, before.size + 1] {
            let other = super::MetadataIdentity { size, ..before };
            assert!(super::scan_stable_patch_candidate(name, other, &mut storage, |_| {}).is_none());
        }
    }

    /// The mapped route for large candidates records the same times as the
    /// read route: none that a same-size rewrite in the tick could match.
    #[test]
    fn a_racy_mapped_patch_candidate_records_no_stamp() {
        let path = std::env::temp_dir().join(format!(
            "bald-racy-mapped-candidate-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"new").unwrap();
        let name = path.to_str().unwrap();
        let before = stat_file(&std::fs::File::open(&path).unwrap()).unwrap();
        let (_, racy) = open_stable_patch_candidate(name, before).unwrap();
        assert_eq!(racy.stamp, 0, "a just-written file is racy");
        std::thread::sleep(std::time::Duration::from_millis(60));
        let (file, settled) = open_stable_patch_candidate(name, before).unwrap();
        assert_eq!(settled, super::note_time(&file.metadata().unwrap()));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn loaded_cache_opens_only_while_its_path_names_it() {
        let path = std::env::temp_dir().join(format!(
            "bald-loaded-cache-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let replacement = path.with_extension("new");
        std::fs::write(&path, b"cache").unwrap();
        let loaded = stat_file(&std::fs::File::open(&path).unwrap()).unwrap();
        assert!(open_loaded_cache(&path, loaded).is_some());
        // Another link renames its own cache over the path.
        std::fs::write(&replacement, b"other").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert!(open_loaded_cache(&path, loaded).is_none());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn output_stamp_uses_precise_time_and_detects_immediate_overwrite() {
        let path = std::env::temp_dir().join(format!(
            "bald-precise-output-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"good").unwrap();
        let start = std::time::SystemTime::now();
        touch_modified(&path).unwrap();
        let stamped = std::fs::metadata(&path).unwrap().modified().unwrap();
        let end = std::time::SystemTime::now();
        assert!(stamped >= start && stamped <= end, "stamp must use precise wall time");
        std::fs::write(&path, b"bad!").unwrap();
        assert_ne!(std::fs::metadata(&path).unwrap().modified().unwrap(), stamped);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn touching_a_missing_output_reports_the_error() {
        let path = std::env::temp_dir().join(format!(
            "bald-missing-touch-output-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        assert_eq!(touch_modified(&path).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn patch_candidate_read_rejects_a_replaced_file() {
        let stem = format!("bald-stable-patch-read-{}-{:?}", std::process::id(), std::thread::current().id());
        let path = std::env::temp_dir().join(&stem);
        let replacement = std::env::temp_dir().join(format!("{stem}-replacement"));
        std::fs::write(&path, b"old").unwrap();
        let before = stat_file(&std::fs::File::open(&path).unwrap()).unwrap();
        let (data, time) = read_stable_patch_candidate(path.to_str().unwrap(), before, 3).unwrap();
        assert_eq!(data, b"old");
        assert_eq!(time.mtime_ns, before.mtime_ns);

        // Same path and length, different inode: the stat sweep's proof no
        // longer describes the descriptor that would be read.
        std::fs::write(&replacement, b"new").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert!(read_stable_patch_candidate(path.to_str().unwrap(), before, 3).is_none());
        let _ = std::fs::remove_file(path);
    }

    /// A patch link records the times its candidate was read under. Read
    /// within a timestamp tick of a write, they would also describe a
    /// same-size rewrite later in that tick, which a later link would then
    /// take for unchanged: such a read must record a stamp that never
    /// matches.
    #[test]
    fn a_racy_patch_candidate_read_records_no_stamp() {
        let path = std::env::temp_dir().join(format!(
            "bald-racy-patch-read-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"new").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let (_, racy) = super::stat_file_timed(&file).unwrap();
        assert_eq!(racy.stamp, 0, "a just-written file is racy");
        std::thread::sleep(std::time::Duration::from_millis(60));
        let (_, settled) = super::stat_file_timed(&file).unwrap();
        assert_eq!(settled, super::note_time(&file.metadata().unwrap()));
        assert_eq!(settled.mtime_ns, racy.mtime_ns);
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(all(test, unix))]
mod regular_tests {
    use super::{open_regular, read_regular};

    /// A FIFO beside the cache is refused at once, for reading or for
    /// writing, rather than waited on; a regular file reads as usual.
    #[test]
    fn a_fifo_beside_the_cache_is_refused_without_waiting() {
        let dir = std::env::temp_dir().join(format!("bald-cache-io-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"state").unwrap();
        assert_eq!(read_regular(&file).unwrap(), b"state");
        assert!(open_regular(&file, true).is_ok());
        let fifo = dir.join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status().is_ok_and(|status| status.success());
        if made {
            assert!(read_regular(&fifo).is_err());
            assert!(open_regular(&fifo, true).is_err());
        }
        assert!(read_regular(std::path::Path::new("/dev/null")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

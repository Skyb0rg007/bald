#[cfg(windows)]
use bald_input_name::file_identity;
use bald_input_name::{MetadataIdentity, NoteTime, metadata_identity, note_time};

/// Whether the file's mtime can still move when its dirty pages are written
/// back. Local Linux filesystems stamp mtime at the write fault, so a
/// finished output's mtime is already final; network and FUSE filesystems
/// let the server stamp it when the data arrives. Unknown platforms are
/// assumed to behave like the latter.
pub fn mtime_moves_at_writeback(file: &std::fs::File) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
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
        // SAFETY: `stat` is a plain C struct the kernel fills on success.
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open for the call and `stat` is writable.
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
            return true;
        }
        // Every magic fits in 32 bits; `f_type`'s width varies by target.
        REMOTE.contains(&(stat.f_type as u32))
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // APFS and HFS+ set a file's mtime when it is written, so only a
        // network or user-space filesystem can move it later.
        const LOCAL: [&[u8]; 2] = [b"apfs", b"hfs"];
        // SAFETY: `stat` is a plain C struct the kernel fills on success.
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open for the call and `stat` is writable.
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
            return true;
        }
        let name: Vec<u8> = (stat.f_fstypename.iter())
            .take_while(|&&byte| byte != 0)
            .map(|&byte| byte as u8)
            .collect();
        !LOCAL.contains(&name.as_slice())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = file;
        true
    }
}

pub fn stat_id(md: &std::fs::Metadata) -> MetadataIdentity {
    metadata_identity(md)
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
pub fn open_loaded_cache(
    path: &std::path::Path,
    loaded: MetadataIdentity,
) -> Option<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .ok()?;
    let now = stat_file(&file)?;
    (now.device == loaded.device && now.inode == loaded.inode).then_some(file)
}

/// `stat_file`, with the timestamps a relink cache records from the same stat.
pub fn stat_file_timed(file: &std::fs::File) -> Option<(MetadataIdentity, NoteTime)> {
    let metadata = file.metadata().ok()?;
    #[cfg(unix)]
    let identity = stat_id(&metadata);
    #[cfg(windows)]
    let identity = file_identity(file, &metadata)?;
    Some((identity, note_time(&metadata)))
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
pub fn read_exact_at(
    file: &std::fs::File,
    mut bytes: &mut [u8],
    mut offset: u64,
) -> std::io::Result<()> {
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
pub fn write_all_at(
    file: &std::fs::File,
    mut bytes: &[u8],
    mut offset: u64,
) -> std::io::Result<()> {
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
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "output path contains an interior NUL",
        )
    })?;
    // UTIME_NOW uses the kernel's coarse filesystem clock on some systems.
    // An immediate same-length write can then retain exactly that timestamp
    // and pass the cached output proof. Explicit wall time preserves the
    // filesystem's nanosecond precision instead of its clock-tick precision.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(std::io::Error::other)?;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: now.as_secs().try_into().map_err(std::io::Error::other)?,
            tv_nsec: now.subsec_nanos().into(),
        },
    ];
    if unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    outlast_change_tick();
    Ok(())
}

/// The touch set the output's ctime from the kernel's coarse clock, which
/// only moves once a tick (1 to 10 ms). A tool that rewrote the output in
/// that same tick, at the same size, and put the mtime back (as `touch -r`
/// or a timestamp-preserving copy does) would leave every recorded time as
/// it was, so the next link would keep its bytes. Callers record the
/// output's identity next, and then release the build: wait for the tick to
/// end first, so any later change moves the ctime (git's "racily clean"
/// problem, closed by waiting rather than by rereading the output).
#[cfg(target_os = "linux")]
fn outlast_change_tick() {
    fn clock(
        id: libc::clockid_t,
        read: unsafe extern "C" fn(libc::clockid_t, *mut libc::timespec) -> libc::c_int,
    ) -> Option<std::time::Duration> {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `time` is a valid timespec for the call to fill.
        if unsafe { read(id, &raw mut time) } != 0 {
            return None;
        }
        Some(std::time::Duration::new(
            u64::try_from(time.tv_sec).ok()?,
            u32::try_from(time.tv_nsec).ok()?,
        ))
    }
    let coarse = || clock(libc::CLOCK_REALTIME_COARSE, libc::clock_gettime);
    let (Some(changed), Some(tick)) = (
        coarse(),
        clock(libc::CLOCK_REALTIME_COARSE, libc::clock_getres),
    ) else {
        return;
    };
    // A tick longer than a jiffy is not the coarse clock's: leave it be.
    if tick > std::time::Duration::from_millis(20) {
        return;
    }
    // At most four ticks, should the clock stall.
    for _ in 0..16 {
        if coarse().is_none_or(|now| now > changed) {
            return;
        }
        std::thread::sleep(tick / 4);
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn outlast_change_tick() {}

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
    let mut data = Vec::with_capacity(expected);
    file.by_ref()
        .take(before.size)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() != expected {
        return None;
    }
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

#[cfg(test)]
mod stable_read_tests {
    use super::{open_loaded_cache, read_stable_patch_candidate, stat_file, touch_modified};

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
        assert!(
            stamped >= start && stamped <= end,
            "stamp must use precise wall time"
        );
        std::fs::write(&path, b"bad!").unwrap();
        assert_ne!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            stamped
        );
        std::fs::remove_file(path).unwrap();
    }

    /// An overwrite right after the touch, at the same size and with the
    /// mtime put back, still moves the ctime: the touch outlasted the tick.
    #[test]
    #[cfg(target_os = "linux")]
    fn an_overwrite_restoring_the_mtime_after_a_touch_moves_the_ctime() {
        let path = std::env::temp_dir().join(format!(
            "bald-touch-tick-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"good").unwrap();
        for _ in 0..20 {
            touch_modified(&path).unwrap();
            let touched = std::fs::metadata(&path).unwrap();
            std::fs::write(&path, b"bad!").unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(touched.modified().unwrap())
                .unwrap();
            let rewritten = std::fs::metadata(&path).unwrap();
            assert_eq!(rewritten.modified().unwrap(), touched.modified().unwrap());
            assert_ne!(
                bald_input_name::change_time_ns(&rewritten),
                bald_input_name::change_time_ns(&touched)
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn touching_a_missing_output_reports_the_error() {
        let path = std::env::temp_dir().join(format!(
            "bald-missing-touch-output-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        assert_eq!(
            touch_modified(&path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn patch_candidate_read_rejects_a_replaced_file() {
        let stem = format!(
            "bald-stable-patch-read-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        );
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
}

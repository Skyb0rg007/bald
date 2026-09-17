#[cfg(windows)]
use bald_input_name::file_identity;
use bald_input_name::{MetadataIdentity, metadata_identity};

pub fn stat_id(md: &std::fs::Metadata) -> MetadataIdentity {
    metadata_identity(md)
}

pub fn stat_file(file: &std::fs::File) -> Option<MetadataIdentity> {
    let metadata = file.metadata().ok()?;
    #[cfg(unix)]
    {
        Some(stat_id(&metadata))
    }
    #[cfg(windows)]
    {
        file_identity(file, &metadata)
    }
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
    Ok(())
}

#[cfg(windows)]
pub fn touch_modified(path: &std::path::Path) -> std::io::Result<()> {
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    let times = std::fs::FileTimes::new().set_modified(std::time::SystemTime::now());
    file.set_times(times)
}

/// Read one large-batch patch candidate while proving that the opened file did
/// not change under us. The verified mtime can then be committed directly;
/// re-statting every patched path after the parallel proof would serialize the
/// batch again and could accidentally record a replacement we never read.
#[inline(never)]
pub fn read_stable_patch_candidate(
    path: &str,
    before: MetadataIdentity,
    max_bytes: u64,
) -> Option<(Vec<u8>, u64)> {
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
    let after = stat_file(&file)?;
    if before != after {
        return None;
    }
    Some((data, after.mtime_ns))
}

#[cfg(test)]
mod stable_read_tests {
    use super::{read_stable_patch_candidate, stat_file, touch_modified};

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
        let (data, mtime) = read_stable_patch_candidate(path.to_str().unwrap(), before, 3).unwrap();
        assert_eq!(data, b"old");
        assert_eq!(mtime, before.mtime_ns);

        // Same path and length, different inode: the stat sweep's proof no
        // longer describes the descriptor that would be read.
        std::fs::write(&replacement, b"new").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert!(read_stable_patch_candidate(path.to_str().unwrap(), before, 3).is_none());
        let _ = std::fs::remove_file(path);
    }
}

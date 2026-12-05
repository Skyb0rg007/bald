//! An independent snapshot taken while rustc is still waiting for an ELF
//! output without a content seal. Only the clone is on Cargo's path.
use std::fs::Metadata;
use std::io;
use std::path::Path;
use tempfile::NamedTempFile;

pub struct Snapshot {
    copy: NamedTempFile,
    metadata: Metadata,
}

impl Snapshot {
    #[cfg(target_os = "linux")]
    pub(super) fn capture(
        output: &Path,
        cache: &Path,
        expected: bald_input_cache_format::CacheOutputIdentity,
    ) -> io::Result<Self> {
        use std::fs::File;
        use std::os::fd::AsRawFd as _;

        let source = File::open(output)?;
        let metadata = source.metadata()?;
        if bald_input_cache_format::CacheOutputIdentity::of(&metadata, bald_input_name::metadata_identity(&metadata))
            != expected
        {
            return Err(io::Error::other("published output changed before reflink"));
        }
        let directory = cache.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let copy = NamedTempFile::new_in(directory)?;
        // SAFETY: FICLONE takes two live file descriptors and no pointers.
        if unsafe { libc::ioctl(copy.as_raw_fd(), libc::FICLONE, source.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if super::metadata_stamp(&metadata) != super::metadata_stamp(&source.metadata()?) {
            return Err(io::Error::other("output changed during reflink"));
        }
        Ok(Self { copy, metadata })
    }

    /// Publish only once the link has committed. The cache stamp must be
    /// taken after the rename, which changes ctime, from this copy's fd.
    pub(super) fn retain(self, cache: &Path) -> io::Result<()> {
        self.copy.as_file().set_permissions(self.metadata.permissions())?;
        self.copy.as_file().set_modified(self.metadata.modified()?)?;
        let kept = super::path_beside(cache);
        let file = self.copy.persist(&kept)?;
        bald_atomic_write::replace(&super::stamp_path(&kept), &super::metadata_stamp(&file.metadata()?))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::Snapshot;
    use crate::{path_beside, restore};
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn cargo_can_replace_the_published_output_before_snapshot_teardown() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("bin");
        let cache = dir.path().join("cache");
        let peer = dir.path().join("cargo-bin");
        std::fs::write(&output, b"published executable").unwrap();
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o751)).unwrap();
        let original = std::fs::metadata(&output).unwrap();
        let expected = bald_input_name::metadata_identity(&original);
        let snapshot = match Snapshot::capture(
            &output,
            &cache,
            bald_input_cache_format::CacheOutputIdentity::of(&original, expected),
        ) {
            Ok(snapshot) => snapshot,
            Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL)) => {
                // Exercise post-clone publication on builders without reflinks.
                let copy = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
                std::fs::copy(&output, copy.path()).unwrap();
                Snapshot { copy, metadata: original }
            }
            Err(error) => panic!("{error}"),
        };
        assert!(!path_beside(&cache).exists());
        std::fs::hard_link(&output, &peer).unwrap();
        std::fs::write(&peer, b"post-link processing").unwrap();
        std::fs::remove_file(&output).unwrap();
        snapshot.retain(&cache).unwrap();
        assert!(restore(&output, &cache, expected));
        assert_eq!(std::fs::read(&output).unwrap(), b"published executable");
        assert_eq!(std::fs::metadata(&output).unwrap().permissions().mode() & 0o777, 0o751);
        assert_eq!(std::fs::read(&peer).unwrap(), b"post-link processing");
    }
}

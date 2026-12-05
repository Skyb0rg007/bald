//! An independent snapshot taken while rustc is still waiting for an ELF
//! output without a content seal. A read lease lets teardown do the copy.
use std::fs::Metadata;
use std::io;
use std::path::Path;
use tempfile::NamedTempFile;

pub struct Snapshot {
    copy: NamedTempFile,
    metadata: Metadata,
    #[cfg(target_os = "linux")]
    guarded: Option<(std::fs::File, bald_output_lease::ReadLease)>,
}

impl Snapshot {
    pub fn method(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        if self.guarded.is_some() {
            return "read lease";
        }
        "reflink"
    }

    #[cfg(target_os = "linux")]
    pub(super) fn capture(
        output: &Path,
        cache: &Path,
        expected: bald_input_cache_format::CacheOutputIdentity,
    ) -> io::Result<Self> {
        use std::fs::File;

        let source = File::open(output)?;
        let metadata = source.metadata()?;
        if bald_input_cache_format::CacheOutputIdentity::of(&metadata, bald_input_name::metadata_identity(&metadata))
            != expected
        {
            return Err(io::Error::other("published output changed before capture"));
        }
        let directory = cache.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let copy = NamedTempFile::new_in(directory)?;
        let lease = bald_output_lease::ReadLease::acquire(&source).ok();
        if lease.is_none() {
            super::linux::reflink(&source, copy.as_file())?;
        }
        if super::metadata_stamp(&metadata) != super::metadata_stamp(&source.metadata()?) {
            return Err(io::Error::other("output changed during capture"));
        }
        Ok(Self { copy, metadata, guarded: lease.map(|lease| (source, lease)) })
    }

    /// Publish only once the link has committed. The cache stamp must be
    /// taken after the rename, which changes ctime, from this copy's fd.
    pub(super) fn retain(self, cache: &Path, unwritten: &[(u64, u64)]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some((source, lease)) = self.guarded {
            super::linux::copy_guarded(&source, self.copy.as_file(), self.metadata.len(), unwritten)?;
            if !lease.finish() {
                return Err(io::Error::other("a writer interrupted output retention"));
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = unwritten;
        self.copy.as_file().set_permissions(self.metadata.permissions())?;
        self.copy.as_file().set_modified(self.metadata.modified()?)?;
        let kept = super::path_beside(cache);
        let file = self.copy.persist(&kept)?;
        bald_atomic_write::replace(&super::stamp_path(&kept), &super::metadata_stamp(&file.metadata()?))
    }
}

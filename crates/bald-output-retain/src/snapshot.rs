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
    output: std::path::PathBuf,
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
        Ok(Self { copy, metadata, output: output.to_owned(), guarded: lease.map(|lease| (source, lease)) })
    }

    /// Publish only once the link has committed. The cache stamp must be
    /// taken after the rename, which changes ctime, from this copy's fd.
    pub(super) fn retain(self, cache: &Path, unwritten: &[(u64, u64)]) -> io::Result<()> {
        let kept = super::path_beside(cache);
        #[cfg(target_os = "linux")]
        let spare = bald_output_spare::beside(&kept);
        #[cfg(target_os = "linux")]
        if let Some((source, lease)) = self.guarded {
            let (len, interrupted) =
                (self.metadata.len(), || io::Error::other("a writer interrupted output retention"));
            // Clone if we can, else write over the previous output as `linux::copy`
            // does: cheaper than new blocks, and cargo's unlink then frees nothing.
            let cloned = super::linux::reflink(&source, self.copy.as_file()).is_ok();
            if !cloned && let Some(file) = super::linux::claim_spare(&spare, &source, len) {
                // Dropping an unfinished lease releases a waiting writer too.
                let filled = super::linux::fill_spare(&source, &file, len, unwritten);
                if let Err(error) = filled.and_then(|()| lease.finish().then_some(()).ok_or_else(interrupted)) {
                    let _ = std::fs::remove_file(&spare);
                    return Err(error);
                }
                file.set_permissions(self.metadata.permissions())?;
                file.set_modified(self.metadata.modified()?)?;
                std::fs::rename(&spare, &kept)?;
                bald_output_spare::name(&self.output, &spare);
                let stamp = super::metadata_stamp(&file.metadata()?);
                return bald_atomic_write::replace(&super::stamp_path(&kept), &stamp);
            }
            if !cloned {
                let _ = std::fs::remove_file(&spare);
                super::linux::copy_guarded(&source, self.copy.as_file(), len, unwritten)?;
            }
            if !lease.finish() {
                return Err(interrupted());
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = unwritten;
        self.copy.as_file().set_permissions(self.metadata.permissions())?;
        self.copy.as_file().set_modified(self.metadata.modified()?)?;
        let file = self.copy.persist(&kept)?;
        #[cfg(target_os = "linux")]
        if self.metadata.len() >= bald_output_spare::LEAST {
            bald_output_spare::name(&self.output, &spare);
        }
        bald_atomic_write::replace(&super::stamp_path(&kept), &super::metadata_stamp(&file.metadata()?))
    }
}

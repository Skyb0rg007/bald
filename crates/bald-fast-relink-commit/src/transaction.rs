//! The commit protocol every format's patch shares. A crash at any point
//! leaves a cache the next link rejects: the output identity is disowned
//! before fields that a code state or side output depends on change, and
//! the patched output's identity, the commit marker, is written last.

#[cfg(feature = "mapped-crash-test")]
mod crash_test;
mod prepare;

use bald_input_cache_format::{CacheHeader, CacheHeaderPatch, CacheOutputIdentity};
use bald_input_cache_io::{open_loaded_cache, write_at};
use bald_input_cache_patch::BuildIdDescriptor;
use bald_input_cache_state::CacheCommit;

/// An open cache can be prepared or disowned. Only a prepared patch
/// exposes the operation that publishes the new output identity.
///
/// ```compile_fail
/// use bald_fast_relink_commit::transaction::Transaction;
/// fn publish_early(tx: Transaction<'_>, out: &std::path::Path) {
///     tx.seal(out, None);
/// }
/// ```
pub struct Transaction<'c> {
    cache: CacheCommit<'c>,
    file: std::fs::File,
    mapped: Option<memmap2::MmapMut>,
}

impl<'c> Transaction<'c> {
    /// Open the loaded cache for in-place updates while its path still
    /// names it (see `open_loaded_cache`).
    pub fn open(cache: CacheCommit<'c>) -> Option<Self> {
        let loaded = cache.read().loaded()?;
        let file = open_loaded_cache(cache.cache_path()?, loaded.file)?;
        Some(Self { cache, file, mapped: None })
    }

    /// Make the cache vouch for no output until `seal`: every proof's
    /// identity check misses, while its input tables stay usable.
    fn withdraw_identity(&mut self) -> bool {
        let Some(loaded) = self.cache.read().loaded() else {
            return false;
        };
        self.write_header(&CacheHeader::output_identity_patch(loaded.output().disowned()))
    }

    /// Write fields through a writable mapping from here on. A mapping wins
    /// once a commit holds hundreds of fields, but its setup is slower than
    /// a handful of writes; false leaves writes going to the file.
    fn map(&mut self) -> bool {
        // SAFETY: the transaction owns the cache file it maps; fields are
        // copied before checksum and marker writes.
        self.mapped = unsafe { memmap2::MmapMut::map_mut(&self.file) }.ok();
        self.mapped.is_some()
    }

    /// Write fields to the file again. No flush: readers observe coherent
    /// page-cache contents, and stale state after a crash only disables the
    /// fast path.
    fn unmap(&mut self) {
        self.mapped = None;
    }

    /// Write `bytes` at `offset`; false if they did not all land.
    fn write(&mut self, offset: usize, bytes: &[u8]) -> bool {
        self.write_field("field", offset, bytes)
    }

    #[inline]
    fn write_field(&mut self, kind: &str, offset: usize, bytes: &[u8]) -> bool {
        match &mut self.mapped {
            Some(cache) => offset
                .checked_add(bytes.len())
                .and_then(|end| cache.get_mut(offset..end))
                .map(|field| mapped_store(kind, offset, field, bytes))
                .is_some(),
            None => write_at(&self.file, bytes, offset as u64).ok() == Some(bytes.len()),
        }
    }

    fn write_header<const N: usize>(&mut self, patch: &CacheHeaderPatch<N>) -> bool {
        self.write(patch.offset(), patch.bytes())
    }

    /// Rewrite the notes check after note fields changed; false leaves the
    /// cache to fail its check.
    fn reseal_notes(&mut self) -> bool {
        match &mut self.mapped {
            #[cfg(not(feature = "mapped-crash-test"))]
            Some(cache) => bald_input_cache_format::seal_notes(cache).is_some(),
            #[cfg(feature = "mapped-crash-test")]
            Some(cache) => bald_input_cache_format::seal_notes_with(cache, |at, field, bytes| {
                mapped_store("checksum", at, field, bytes);
            })
            .is_some(),
            None => crate::reseal_notes(&self.file),
        }
    }

    /// Withdraw the old identity before a format mutates its manifest or side outputs.
    pub fn disown(mut self) -> Option<Disowned<'c>> {
        self.withdraw_identity().then_some(Disowned(self))
    }
}

/// A format can now update dependencies of the withdrawn identity.
pub struct Disowned<'c>(Transaction<'c>);

/// The PE note repairs and their checksum have landed.
pub struct RepairedNotes<'c>(Transaction<'c>);

/// All cache fields required by the chosen patch have been written.
pub struct ReadyToSeal<'c>(Transaction<'c>);

impl ReadyToSeal<'_> {
    /// Commit: write the patched output's identity (`patched_identity`), the
    /// marker that makes every field before it count. False if the output
    /// cannot be stated or the marker did not land; either leaves a cache
    /// the next link rejects.
    pub fn seal(self, out: &std::path::Path, build_id: Option<BuildIdDescriptor>) -> bool {
        match crate::patched_identity(self.0.cache, out, build_id) {
            Some(identity) => self.seal_identity(identity),
            None => false,
        }
    }

    /// [`ReadyToSeal::seal`] with the identity already taken.
    pub fn seal_identity(mut self, identity: CacheOutputIdentity) -> bool {
        crate::crash_point();
        let patch = CacheHeader::output_identity_patch(identity);
        self.0.write_field("identity", patch.offset(), patch.bytes())
    }
}

#[inline]
fn mapped_store(_kind: &str, _offset: usize, field: &mut [u8], bytes: &[u8]) {
    #[cfg(feature = "mapped-crash-test")]
    crash_test::before_store(_kind, _offset, field, bytes);
    field.copy_from_slice(bytes);
}

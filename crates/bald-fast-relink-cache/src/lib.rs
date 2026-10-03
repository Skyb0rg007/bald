//! Read-only cache proofs for null and incremental fast relinks.
//!
//! This crate only proves that an existing output can be reused or patched and
//! returns an owned transaction plan. `bald-fast-relink-commit` owns every
//! mutation, while general parse-result caching remains in `bald-input-cache`.

mod inspect;
mod manifest;
mod stat_sweep;

use bald_fast_relink_plan::{CacheUpdatePlan, FastPatchPlan, FastRelinkMiss, FastVerdict};
use bald_input_cache_format::Loaded;
use bald_input_cache_io::stat_path;
use bald_input_cache_patch::{BuildIdDescriptor, PatchPlan};
use bald_input_cache_state::{CacheRead, args_identity};
use bald_input_name::MetadataIdentity;

/// Prove whether the existing output can be reused or incrementally patched.
/// The caller must explicitly commit either successful plan; every doubt
/// returns `Full(reason)` without mutating the cache or output.
pub fn fast_relink<'arg>(
    cache: CacheRead<'_>,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
) -> FastVerdict {
    let Some(loaded) = cache.loaded() else {
        return if cache.is_enabled() {
            FastVerdict::Full(FastRelinkMiss::CacheUnavailable)
        } else {
            FastVerdict::Full(FastRelinkMiss::CacheDisabled)
        };
    };
    let Some(output) = cache.output_path() else {
        return FastVerdict::Full(FastRelinkMiss::CacheDisabled);
    };
    let Some(arguments) = args_identity(cache) else {
        return FastVerdict::Full(FastRelinkMiss::CacheDisabled);
    };
    let args_hash = arguments.args_hash();
    let rename_args_hash = arguments.rename_args_hash();
    let strict_args_match = args_hash != 0 && loaded.args_hash == args_hash;
    let rename_args_match = !strict_args_match
        && args_hash != 0
        && rename_args_hash != 0
        && loaded.rename_args_hash == rename_args_hash;
    if !strict_args_match && !rename_args_match {
        // A link that vetoed the null path stores no arguments hash at all.
        let miss = if loaded.args_hash == 0 {
            FastRelinkMiss::NullVetoed
        } else {
            FastRelinkMiss::CommandChanged
        };
        return FastVerdict::Full(miss);
    }
    if loaded.notes.is_empty() {
        return FastVerdict::Full(FastRelinkMiss::ManifestMissing);
    }
    if !output_is_current(loaded, output) {
        return FastVerdict::Full(FastRelinkMiss::OutputChanged);
    }

    let Some(manifest) = manifest::decode(
        loaded,
        args_hash,
        rename_args_hash,
        rename_args_match,
        current_direct_inputs,
    ) else {
        return FastVerdict::Full(FastRelinkMiss::ManifestRejected);
    };
    let Some(candidates) = stat_sweep::sweep(&manifest) else {
        return FastVerdict::Full(FastRelinkMiss::InputProofFailed);
    };
    // Sections placed verbatim are checked against the output itself rather
    // than a stored hash. An unreadable output only makes them all count
    // as changed.
    let file = (!candidates.is_empty())
        .then(|| std::fs::File::open(output).ok())
        .flatten();
    // SAFETY: a read-only view of the linker's own output, dropped before
    // any patch is committed to it.
    let map = file.and_then(|file| unsafe { memmap2::Mmap::map(&file) }.ok());
    let Some(inspection) = inspect::inspect(
        loaded,
        map.as_deref().unwrap_or_default(),
        &candidates,
        manifest.files.len(),
        manifest.rename.is_some(),
    ) else {
        return FastVerdict::Full(FastRelinkMiss::PatchProofFailed);
    };
    let cache = CacheUpdatePlan {
        repairs: inspection.repairs,
        rename: manifest.rename,
    };
    if inspection.patch_files.is_empty() {
        FastVerdict::Null(cache)
    } else {
        FastVerdict::Patch(FastPatchPlan {
            output: PatchPlan {
                files: inspection.patch_files,
                build_id: (loaded.bid_kind == 1).then_some(BuildIdDescriptor {
                    output_offset: loaded.bid_off,
                    len: loaded.bid_len,
                }),
            },
            cache,
        })
    }
}

fn output_is_current(loaded: &Loaded<'_>, output: &std::path::Path) -> bool {
    // Inode and device are part of the identity, so a recreated output with a
    // copied timestamp cannot pass this check.
    let Some((metadata, identity)) = stat_path(output) else {
        return false;
    };
    let expected = MetadataIdentity {
        size: loaded.out_size,
        mtime_ns: loaded.out_mtime_ns,
        inode: loaded.out_ino,
        device: loaded.out_dev,
    };
    metadata.is_file() && identity == expected
}

/// Whether the previous invocation completed a null or patch relink.
///
/// The advisory hint lets the automatic router optimize repeated warm relinks
/// while the first warm check after every full link retains the established
/// full-link pool construction order.
pub fn recent_fast_relink(cache: CacheRead<'_>) -> bool {
    cache.loaded().is_some_and(|loaded| loaded.recent_relink)
}

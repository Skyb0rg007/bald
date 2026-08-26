//! Read-only cache proofs for null and incremental fast relinks.
//!
//! This crate only proves that an existing output can be reused or patched and
//! returns an owned transaction plan. `bald-fast-relink-commit` owns every
//! mutation, while general parse-result caching remains in `bald-input-cache`.

macro_rules! fast_debug {
    ($($token:tt)*) => {
        if std::env::var_os("BALD_PATCH_DEBUG").is_some() {
            eprintln!("bald-fast-debug: {}", format!($($token)*));
        }
    };
}

mod inspect;
mod manifest;
mod stat_sweep;

pub use bald_fast_relink_plan::FastVerdict;
use bald_fast_relink_plan::{CacheUpdatePlan, FastPatchPlan};
use bald_input_cache_patch::PatchPlan;
use bald_input_cache_state::{ARGS_HASH, LOADED, Loaded, OUTPUT_PATH, RENAME_ARGS_HASH, stat_path};
use std::sync::atomic::Ordering;

/// Prove whether the existing output can be reused or incrementally patched.
/// The caller must explicitly commit either successful plan; every doubt
/// returns `Full` without mutating the cache or output.
pub fn fast_relink(current_direct_inputs: &dyn Fn() -> Vec<&'static str>) -> FastVerdict {
    use FastVerdict::Full;

    fast_debug!("fast_relink: enter");
    if std::env::var_os("BALD_NULL").is_some_and(|value| value == "0") {
        return Full;
    }
    let (Some(Some(loaded)), Some(output)) = (LOADED.get(), OUTPUT_PATH.get()) else {
        fast_debug!("no loaded cache or output path");
        return Full;
    };
    let args_hash = ARGS_HASH.load(Ordering::Relaxed);
    let rename_args_hash = RENAME_ARGS_HASH.load(Ordering::Relaxed);
    let strict_args_match = args_hash != 0 && loaded.args_hash == args_hash;
    let rename_args_match = !strict_args_match
        && args_hash != 0
        && rename_args_hash != 0
        && loaded.rename_args_hash == rename_args_hash;
    if (!strict_args_match && !rename_args_match) || loaded.notes.is_empty() {
        fast_debug!(
            "args mismatch (stored {:x}/{:x} vs {:x}/{:x}) or empty notes",
            loaded.args_hash,
            loaded.rename_args_hash,
            args_hash,
            rename_args_hash
        );
        return Full;
    }
    if !output_is_current(loaded, output) {
        return Full;
    }

    let Some(manifest) = manifest::decode(
        loaded,
        args_hash,
        rename_args_hash,
        rename_args_match,
        current_direct_inputs,
    ) else {
        return Full;
    };
    let Some(candidates) = stat_sweep::sweep(&manifest) else {
        return Full;
    };
    let Some(inspection) = inspect::inspect(
        loaded,
        &candidates,
        manifest.files.len(),
        manifest.rename.is_some(),
    ) else {
        return Full;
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
                build_id: (loaded.bid_kind == 1).then_some((loaded.bid_off, loaded.bid_len)),
            },
            cache,
        })
    }
}

fn output_is_current(loaded: &Loaded, output: &std::path::Path) -> bool {
    // Inode and device are part of the identity, so a recreated output with a
    // copied timestamp cannot pass this check.
    let Some((metadata, identity)) = stat_path(output) else {
        return false;
    };
    let expected = (
        loaded.out_size,
        loaded.out_mtime_ns,
        loaded.out_ino,
        loaded.out_dev,
    );
    if !metadata.is_file() || identity != expected {
        fast_debug!("output stat mismatch: {identity:?} vs stored {expected:?}");
        return false;
    }
    true
}

/// Whether the previous invocation completed a null or patch relink.
///
/// The advisory hint lets the automatic router optimize repeated warm relinks
/// while the first warm check after every full link retains the established
/// full-link pool construction order.
pub fn recent_fast_relink() -> bool {
    LOADED
        .get()
        .and_then(|loaded| loaded.as_ref())
        .is_some_and(|loaded| loaded.recent_relink)
}

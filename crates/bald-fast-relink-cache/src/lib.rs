//! Read-only cache proofs for null and incremental fast relinks.
//!
//! This crate only proves that an existing output can be reused or patched and
//! returns an owned transaction plan. `bald-fast-relink-commit` owns every
//! mutation, while general parse-result caching remains in `bald-input-cache`.

use bald_fast_relink_inspect as inspect;
mod manifest;
mod stat_sweep;

use bald_fast_relink_plan::input::{FileCheck, InputManifest};
use bald_fast_relink_plan::{
    CacheUpdatePlan, ChangedInput, FastPatchPlan, FastRelinkMiss, FastVerdict, ForeignChanges, ForeignVerdict,
};
use bald_input_cache_format::Loaded;
use bald_input_cache_io::{is_loaded_output, stat_path};
use bald_input_cache_patch::{BuildIdDescriptor, PatchPlan};
use bald_input_cache_state::{CacheRead, args_identity, output_digests};
use bald_input_patch_bytes::InputBytes;
use bald_performance_policy::fast_relink::PRODUCTION as FAST_RELINK_POLICY;

/// Prove whether the existing output can be reused or incrementally patched.
/// The caller must explicitly commit either successful plan; every doubt
/// returns `Full(reason)` without mutating the cache or output.
pub fn fast_relink<'arg>(cache: CacheRead<'_>, current_direct_inputs: &dyn Fn() -> Vec<&'arg str>) -> FastVerdict {
    fast_relink_with_routes(cache, current_direct_inputs, true)
}

/// Decline during inspection when the backend cannot consume deferred routes.
/// A refusal drops every partial plan before any output/cache commit.
pub fn fast_relink_with_routes<'arg>(
    cache: CacheRead<'_>,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
    allow_deferred_routes: bool,
) -> FastVerdict {
    let limit = FAST_RELINK_POLICY.max_rehash_bytes();
    fast_relink_within(cache, current_direct_inputs, allow_deferred_routes, limit)
}

/// [`fast_relink_with_routes`] for changed inputs of `limit` bytes at most:
/// more are refused from their sizes, before any is read.
pub fn fast_relink_within<'arg>(
    cache: CacheRead<'_>,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
    allow_deferred_routes: bool,
    limit: u64,
) -> FastVerdict {
    // Sections placed verbatim are checked against the output itself rather
    // than a stored hash. An unreadable output only makes them all count
    // as changed. The view is only taken once some input changed.
    let output = std::sync::OnceLock::new();
    let map_output = || {
        output.get_or_init(|| {
            let file = cache.output_path().and_then(|path| std::fs::File::open(path).ok());
            // SAFETY: a read-only view of the linker's own output, dropped
            // before any patch is committed to it.
            file.and_then(|file| unsafe { memmap2::Mmap::map(&file) }.ok())
        })
    };
    let reads = inspect::Reads {
        digests: None,
        limit,
        map: false,
        map_medium: false,
        requires_patch_entry: true,
        fixed_macho_inputs: None,
        max_files: FAST_RELINK_POLICY.patch_count_limit(),
        rebuilt_limit: None,
        rebuilt_most: usize::MAX,
    };
    let proved = prove(cache, current_direct_inputs, reads, &|check, data, hash, mtime| {
        let loaded = cache.loaded().ok_or(FastRelinkMiss::CacheUnavailable)?;
        let output = map_output().as_deref().unwrap_or_default();
        let file = inspect::build_patch_file(loaded, output, check, data, hash, mtime)
            .ok_or(FastRelinkMiss::PatchProofFailed)?;
        if !allow_deferred_routes && !file.route_changes.is_empty() {
            // An unhandled numeric route declines the byte patch, not a CET
            // state proof. Structural re-placement can prove it independently.
            return Err(FastRelinkMiss::PatchProofFailed);
        }
        Ok(file)
    });
    let (cache_plan, patch_files) = match proved {
        Ok(proved) => proved,
        Err(miss) => return FastVerdict::Full(miss),
    };
    if patch_files.is_empty() {
        return FastVerdict::Null(cache_plan);
    }
    let Some(loaded) = cache.loaded() else {
        return FastVerdict::Full(FastRelinkMiss::CacheUnavailable);
    };
    // A size relocation in any object may name a resized definition in
    // another. Window restoration cannot update its old applied value.
    if loaded.size_relocations && patch_files.iter().any(|file| file.symbol_sizes_changed) {
        return FastVerdict::Full(FastRelinkMiss::PatchProofFailed);
    }
    FastVerdict::Patch(FastPatchPlan {
        output: PatchPlan {
            lld: false,
            repairs: Vec::new(),

            originals: Vec::new(),
            code_rewrites: Vec::new(),
            metadata: None,
            files: patch_files,
            build_id: (loaded.bid_kind == 1)
                .then_some(BuildIdDescriptor { output_offset: loaded.bid_off, len: loaded.bid_len }),
        },
        cache: cache_plan,
    })
}

/// Prove null reuse for a backend that must rebuild after any content drift.
/// Keep the ELF inspection limits and timestamp repairs without building patches.
pub fn null_relink<'arg>(
    cache: CacheRead<'_>,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
    changed: FastRelinkMiss,
) -> FastVerdict {
    let reads = inspect::Reads {
        digests: None,
        limit: FAST_RELINK_POLICY.max_rehash_bytes(),
        map: false,
        map_medium: false,
        requires_patch_entry: true,
        fixed_macho_inputs: None,
        max_files: FAST_RELINK_POLICY.patch_count_limit(),
        rebuilt_limit: None,
        rebuilt_most: usize::MAX,
    };
    match prove::<std::convert::Infallible>(cache, current_direct_inputs, reads, &|_, _, _, _| Err(changed)) {
        Ok((plan, _)) => FastVerdict::Null(plan),
        Err(reason) => FastVerdict::Full(reason),
    }
}

/// [`fast_relink`] for a format that proves and writes its own patches:
/// the same argument, rename, output and input proofs, but each changed
/// input comes back with its new bytes instead of an ELF patch.
pub fn foreign_relink<'arg>(
    cache: CacheRead<'_>,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
    fixed_macho_inputs: Option<&dyn bald_fast_relink_plan::ResizeProof>,
) -> ForeignVerdict {
    foreign_relink_within(cache, current_direct_inputs, foreign_reads(cache, fixed_macho_inputs))
}

/// [`foreign_relink`] for the ELF re-placing patch, which is worth hashing
/// far more changed input for.
pub fn replace_relink<'arg>(
    cache: CacheRead<'_>,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
) -> ForeignVerdict {
    let limit = FAST_RELINK_POLICY.max_replace_rehash_bytes();
    let (rebuilt_limit, rebuilt_most) = rebuilt_limit(cache).unzip();
    let rebuilt_most = rebuilt_most.unwrap_or(usize::MAX);
    let reads = inspect::Reads { limit, rebuilt_limit, rebuilt_most, ..foreign_reads(cache, None) };
    foreign_relink_within(cache, current_direct_inputs, reads)
}

fn foreign_relink_within<'arg>(
    cache: CacheRead<'_>,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
    reads: inspect::Reads<'_>,
) -> ForeignVerdict {
    match prove(cache, current_direct_inputs, reads, &foreign_input) {
        Err(miss) => ForeignVerdict::Full(miss),
        Ok((cache, files)) if files.is_empty() => ForeignVerdict::Null(cache),
        Ok((cache, files)) => ForeignVerdict::Changed(ForeignChanges::new(cache, files)),
    }
}

/// [`foreign_relink`] for a link whose arguments the caller proved another
/// way: the cached link's inputs are `manifest`, and only the output and
/// input proofs run.
pub fn foreign_relink_manifest(
    cache: CacheRead<'_>,
    manifest: InputManifest<'_>,
) -> Result<(CacheUpdatePlan, Vec<ChangedInput>), FastRelinkMiss> {
    let loaded = cache.loaded().ok_or(FastRelinkMiss::CacheUnavailable)?;
    // Only the ELF re-placing patch proves a manifest of its own.
    let limit = FAST_RELINK_POLICY.max_replace_rehash_bytes();
    let (rebuilt_limit, rebuilt_most) = rebuilt_limit(cache).unzip();
    let rebuilt_most = rebuilt_most.unwrap_or(usize::MAX);
    let reads = inspect::Reads { limit, rebuilt_limit, rebuilt_most, ..foreign_reads(cache, None) };
    prove_inputs(cache, loaded, manifest, reads, &foreign_input)
}

/// The objects a re-placing patch lays out sooner than a full link writes
/// the image. A project whose every edit
/// rebuilds more is told so before a byte of them is read.
fn rebuilt_limit(cache: CacheRead<'_>) -> Option<(u64, usize)> {
    let loaded = cache.loaded()?;
    let direct = loaded.index.keys().filter(|key| !key.contains(&b'(')).filter_map(|key| std::str::from_utf8(key).ok());
    let rustc = bald_output_retain::driven_by_rustc(direct);
    let most = FAST_RELINK_POLICY.replace_sooner_bytes(loaded.output().identity().size, rustc);
    // Or as many as an edit whose patch of this output lost to the link in
    // full, less one: what a patch costs for its size is the project's.
    let learned = bald_elf_replace_spaced::Record::of(cache.cache_path()).learned();
    let objects = FAST_RELINK_POLICY.replace_sooner_objects(loaded.output().identity().size, rustc);
    Some((learned.map_or(most, |lost| most.min(lost.saturating_sub(1))), objects))
}

/// The patch keeps the changed inputs' bytes for the rest of the process,
/// so they are mapped rather than copied.
fn foreign_reads<'a, 'link: 'a>(
    cache: CacheRead<'link>,
    fixed_macho_inputs: Option<&'a dyn bald_fast_relink_plan::ResizeProof>,
) -> inspect::Reads<'a> {
    inspect::Reads {
        digests: cache.probe_digests(),
        limit: FAST_RELINK_POLICY.max_foreign_rehash_bytes(),
        map: true,
        map_medium: false,
        requires_patch_entry: false,
        fixed_macho_inputs,
        max_files: FAST_RELINK_POLICY.max_foreign_patch_files(),
        rebuilt_limit: None,
        rebuilt_most: usize::MAX,
    }
}

fn foreign_input(
    check: &FileCheck<'_>,
    data: InputBytes,
    hash: u64,
    mtime: Option<bald_input_name::NoteTime>,
) -> Result<ChangedInput, FastRelinkMiss> {
    Ok(ChangedInput {
        path: check.path.to_owned(),
        cache_path: check.cache_path.to_owned(),
        read_time: data.read_time(),
        data: data.leak(),
        content_hash: hash,
        verified_time: mtime,
        note_size_off: check.size_field_off,
        note_mtime_off: check.mtime_field_off,
        note_chash_off: check.chash_field_off,
    })
}

/// The proof both verdicts share: the cache bookkeeping, and what `build`
/// made of each changed input.
fn prove<'arg, P: Send>(
    cache: CacheRead<'_>,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
    reads: inspect::Reads,
    build: &inspect::Build<'_, P>,
) -> Result<(CacheUpdatePlan, Vec<P>), FastRelinkMiss> {
    let Some(loaded) = cache.loaded() else {
        return Err(if cache.is_enabled() { FastRelinkMiss::CacheUnavailable } else { FastRelinkMiss::CacheDisabled });
    };
    let arguments = args_identity(cache).ok_or(FastRelinkMiss::CacheDisabled)?;
    let args_hash = arguments.args_hash();
    let rename_args_hash = arguments.rename_args_hash();
    let recorded = loaded.recorded_command();
    let strict_args_match = args_hash != 0 && recorded.strict() == Some(args_hash);
    let rename_args_match =
        !strict_args_match && args_hash != 0 && rename_args_hash != 0 && recorded.rename() == Some(rename_args_hash);
    if !strict_args_match && !rename_args_match {
        // A link that vetoed the null path stores no arguments hash at all.
        return Err(if recorded.strict().is_none() {
            FastRelinkMiss::NullVetoed
        } else {
            FastRelinkMiss::CommandChanged
        });
    }
    if loaded.notes.is_empty() {
        return Err(FastRelinkMiss::ManifestMissing);
    }
    let manifest =
        manifest::decode(loaded, cache.chroot(), args_hash, rename_args_hash, rename_args_match, current_direct_inputs)
            .ok_or(FastRelinkMiss::ManifestRejected)?;
    prove_inputs(cache, loaded, manifest, reads, build)
}

/// The output and input proofs, for the cached link's inputs `manifest`.
fn prove_inputs<P: Send>(
    cache: CacheRead<'_>,
    loaded: &Loaded<'_>,
    manifest: InputManifest<'_>,
    reads: inspect::Reads,
    build: &inspect::Build<'_, P>,
) -> Result<(CacheUpdatePlan, Vec<P>), FastRelinkMiss> {
    let output = cache.output_path().ok_or(FastRelinkMiss::CacheDisabled)?;
    // A changed input of a link that ran LTO is never patched: a native edit
    // can change what the plugin kept, inlined or internalized.
    let refuse: &inspect::Build<'_, P> = &|_, _, _, _| Err(FastRelinkMiss::NullOnly);
    let build = if manifest.null_only { refuse } else { build };
    if reads.requires_patch_entry
        && bald_elf_archive_patch::resize::rejects_before_output(
            loaded,
            manifest.rename.is_some(),
            manifest.files.iter().map(|f| (f.cache_path, f.disk_path.as_ref(), f.size)),
        )
    {
        return Err(FastRelinkMiss::InputProofFailed);
    }
    // rustc deletes its output before each link: the copy kept beside the
    // cache, if it is the cached output, takes its place.
    let output_restored = bald_output_retain::restored(cache, output)
        || cache.cache_path().is_some_and(|cache_path| {
            bald_output_retain::restore_in_link(cache, output, cache_path, loaded.output().identity())
        });
    if !output_restored && !output_is_current(loaded, output) {
        return Err(FastRelinkMiss::OutputChanged);
    }
    // Coarse timestamps leave an in-place rewrite within their tick
    // invisible to the identity: there the recorded digest decides.
    let digests = output_digests(cache);
    if !bald_input_cache_io::output_digest::matches_cached(loaded, output, digests) {
        return Err(FastRelinkMiss::OutputChanged);
    }
    let candidates = stat_sweep::sweep(
        &manifest,
        reads.fixed_macho_inputs.is_some_and(|p| p.fixed_objects()),
        (reads.requires_patch_entry && !loaded.incremental).then_some(loaded),
    )
    .ok_or(FastRelinkMiss::InputProofFailed)?;
    let inspection =
        inspect::inspect(loaded, &candidates, manifest.files.len(), manifest.rename.is_some(), reads, build)?;
    let plan = CacheUpdatePlan {
        code_root: None,
        repairs: inspection.repairs,
        rename: manifest.rename,
        output_restored,
        warnings: manifest.warnings.iter().map(|&text| text.to_owned()).collect(),
    };
    Ok((plan, inspection.patch_files))
}

fn output_is_current(loaded: &Loaded<'_>, output: &std::path::Path) -> bool {
    stat_path(output)
        .is_some_and(|(metadata, identity)| metadata.is_file() && is_loaded_output(loaded, &metadata, identity, false))
}

/// Whether the previous invocation completed a null or patch relink.
///
/// The advisory hint lets the automatic router optimize repeated warm relinks
/// while the first warm check after every full link retains the established
/// full-link pool construction order.
pub fn recent_fast_relink(cache: CacheRead<'_>) -> bool {
    cache.loaded().is_some_and(|loaded| loaded.recent_relink)
}

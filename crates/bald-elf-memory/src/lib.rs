use anyhow::Result;
use bald_args_common::{Input, InputKind};
use bald_elf_estimate::{InputEstimate, PrimedSizes, input_size_estimate};
#[cfg(test)]
use bald_input_arena_seed::riscv_arena_seed;
use bald_input_types::FileRef;
use bald_output_policy::memory::{CompactPrepopulateRoute, ModerateGcProbe, PRODUCTION as MEMORY_POLICY};
use bald_output_prepopulate::LayoutPrepopulate;
use bald_pool_policy::PRODUCTION as POOL_POLICY;
use rayon::prelude::*;

/// Short, fully priced direct-file links can defer initial-arena advice
/// before worker startup. Large or unpriced fan-in keeps its existing policy.
#[inline]
pub fn may_defer_initial_heap(inputs: &[Input<'_>], estimate: InputEstimate) -> bool {
    let short_direct = estimate.two_direct_files
        || (inputs.len() == 3
            && inputs.iter().all(|input| matches!(input.kind, InputKind::File(_) | InputKind::ScriptFile(_))));
    short_direct && estimate.bytes.is_some_and(|bytes| bytes <= 8 << 20)
}

/// Many input mappings take the process's mmap write lock; concurrent
/// output faults need its read lock. Compact hosts leave that phase alone
/// and hide output preparation under the later extraction and layout.
pub fn defer_layout_prepopulate(inputs: usize) -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if inputs < 1024 || bald_pool_topology::linux_hybrid_host() {
            return false;
        }
        let topology = bald_pool_topology::TopologySnapshot::current();
        MEMORY_POLICY.defer_layout_prepopulate(
            inputs,
            topology.logical_cpus().max(bald_pool_topology::inherited_cpus().map_or(0, <[usize]>::len)),
            topology.logical_per_core(),
            topology.performance_cores(),
        )
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = inputs;
        false
    }
}

#[inline]
pub fn compact_wide_arena(input_count: usize, estimate: InputEstimate, expansion_workers: usize) -> bool {
    MEMORY_POLICY.compact_wide_arena(
        input_count,
        estimate.bytes.is_some_and(|bytes| POOL_POLICY.is_small_link(bytes)),
        expansion_workers,
    )
}

#[expect(clippy::too_many_arguments, reason = "the link's inputs, its output and the shape of the write stay explicit")]
pub fn start_layout_prepopulate(
    inputs: &[Input<'_>],
    primed: Option<&PrimedSizes>,
    lib_dirs: &[std::path::PathBuf],
    estimated_input_bytes: Option<u64>,
    output_transaction: &bald_output_io::OutputTransaction,
    output: &std::path::Path,
    relocatable: bool,
    gc_sections: bool,
    link_workers: usize,
    strip_debug: bool,
    early_liveness: bool,
) -> Result<Option<LayoutPrepopulate>> {
    if !cfg!(target_os = "linux") || relocatable {
        return Ok(None);
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    start_arena_stock(inputs.len(), link_workers);
    // A large existing output supplies a concrete page estimate even when
    // a few archives hide the link's scale from command-line shape heuristics.
    // Section GC does not change that: unprepared pages leave the write's
    // faulting workers contending on the file's dirty-page lock. A link of
    // few inputs has little input mapping for this advice to delay, so a
    // smaller existing output starts early too; with hundreds of inputs it
    // slows input loading more than it saves.
    if let Ok(metadata) = std::fs::symlink_metadata(output)
        && ((inputs.len() >= 64 && metadata.len() >= 512 << 20) || (inputs.len() < 256 && metadata.len() >= 32 << 20))
    {
        let len = usize::try_from(metadata.len().min(8 << 30)).unwrap_or(usize::MAX & !4095);
        let workers = if len < 512 << 20 { 4 } else { 16 };
        // Nor is a few inputs' mapping worth waiting for: begun after it, the
        // advice takes resolution's and layout's cores instead.
        let defer = inputs.len() >= 256 && defer_output_until_inputs(link_workers);
        if let Some(prepared) =
            start_scheduled_preparation(output_transaction, output, (len, len), workers, false, (link_workers, defer))?
        {
            return Ok(Some(prepared));
        }
    }
    // Reuse the startup estimate before pricing the many-input endpoints.
    // Tiny links cannot hide useful work under a large output reservation;
    // keep the compact-input routes and concrete existing-output advice.
    if inputs.len() >= 200 && estimated_input_bytes.is_some_and(|bytes| bytes <= 4 << 20) {
        return Ok(None);
    }
    // Set for a route not measured on hybrid hosts.
    let mut hybrid_exempt = false;
    let (mib, held_mib) = if let Some(route) = compact_layout_prepopulate_mib(inputs, primed, lib_dirs, gc_sections) {
        route
    } else {
        // Starting early reserves disk space and adds faulting traffic to
        // every phase. It pays when a long many-object layout can hide
        // the faults of a substantial output. Rust compiler-driver links
        // put their runtime and standard-library archives at the command
        // tail, so the final inputs say more about the output work than
        // the first ones do; a light tail still qualifies behind a heavy
        // head of the link's own codegen units.
        // Only a positive endpoint gate pays to price the middle.
        let mut head_input_bytes = 0u64;
        let mut tail_input_bytes = 0u64;
        if let Some(total_input_bytes) = MEMORY_POLICY.layout_prepopulate_input_bytes(inputs.len(), |index| {
            let bytes = input_size_estimate(primed, &inputs[index]);
            if MEMORY_POLICY.giant_head_sample(index) {
                head_input_bytes = head_input_bytes.saturating_add(bytes);
            }
            if MEMORY_POLICY.giant_tail_sample(inputs.len(), index) {
                tail_input_bytes = tail_input_bytes.saturating_add(bytes);
            }
            bytes
        }) {
            let mib = MEMORY_POLICY.layout_prepopulate_mib_for_shape(inputs.len(), total_input_bytes, head_input_bytes);
            hybrid_exempt = MEMORY_POLICY.giant_light_tail(tail_input_bytes);
            (mib, None)
        } else {
            let Some(mib) = gc_sections.then(|| moderate_gc_prepopulate_mib(inputs, primed)).flatten() else {
                return Ok(None);
            };
            (mib, None)
        }
    };
    // Large predicted mappings spend otherwise-idle layout cores prefaulting
    // more of the output. Smaller links retain the established width.
    let prepopulate_workers = MEMORY_POLICY.prepopulate_workers(mib, link_workers);
    // A reused output keeps its preparation; it was not measured on hybrid hosts.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if !hybrid_exempt
        && !MEMORY_POLICY.hybrid_fresh_prepopulate(mib)
        && bald_pool_topology::linux_hybrid_host()
        && std::fs::symlink_metadata(output).is_err()
    {
        return Ok(None);
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    let _ = hybrid_exempt;
    let len = mib << 20;
    // Without GC, COMDAT dedup prices the live input before resolution, and
    // the reservation settles there: until then, prepare only a quarter. A
    // command-line estimate can overshoot its image fourfold, and preparing
    // the excess slowed input loading sixfold. Giant reservations sit below
    // their images and keep preparing.
    let hold = if gc_sections || len >= bald_output_populate::GROWABLE_MIN {
        MEMORY_POLICY.prepopulate_hold(len)
    } else {
        len / 4
    };
    let mut held = (len, held_mib.map_or(hold, |mib| mib << 20));
    if let Some(bound) = compact_output_hold(len, output, early_liveness) {
        held.1 = held.1.min(bound);
    }
    let foreground = (link_workers, defer_output_until_inputs(link_workers));
    // tmpfs prepares half of a sub-GiB estimate and all of a larger one. A
    // stripped image can be far below an estimate priced with its debug
    // inputs: Clang debug linked with --strip-debug prepared 2 GiB for a
    // 669 MiB image, 29% slower with 1 GB more resident memory.
    let tmpfs = !strip_debug || mib < 1_024;
    let prepared =
        start_scheduled_preparation(output_transaction, output, held, prepopulate_workers, tmpfs, foreground)?;
    if let Some(prepared) = &prepared
        && held.1 == len
        && let Some(hold) = MEMORY_POLICY.fast_prepopulate_hold(len, gc_sections)
    {
        prepared.hold_while_fast(hold);
    }
    Ok(prepared)
}

/// Bound unpriced output faults on compact disk-backed links. Existing
/// settle_at calls release the budget after COMDAT selection or section GC.
fn compact_output_hold(len: usize, output: &std::path::Path, early_liveness: bool) -> Option<usize> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if len < 1 << 30 {
            return None;
        }
        let topology = bald_pool_topology::TopologySnapshot::current();
        let bound = MEMORY_POLICY.speculative_output_hold(
            len,
            topology.logical_cpus().max(bald_pool_topology::inherited_cpus().map_or(0, <[usize]>::len)),
            topology.logical_per_core(),
            topology.performance_cores(),
            early_liveness,
        )?;
        // Leave unrepresented topology classes before probing the filesystem.
        // Existing output paths retain their adaptive preparation holds.
        if bald_pool_topology::linux_hybrid_host() || std::fs::symlink_metadata(output).is_ok() {
            return None;
        }
        // tmpfs has a separately measured preparation route. A fresh working
        // file lives in this directory even when the final spelling is a link.
        let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
        let directory = std::fs::File::open(parent).ok()?;
        bald_output_prepopulate::prepopulate_supported_on_file_system(&directory).then_some(bound)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (len, output, early_liveness);
        None
    }
}

fn start_scheduled_preparation(
    transaction: &bald_output_io::OutputTransaction,
    output: &std::path::Path,
    span: (usize, usize),
    workers: usize,
    allow_tmpfs: bool,
    (foreground, deferred): (usize, bool),
) -> Result<Option<LayoutPrepopulate>> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let workers = smt_preparation_workers(workers, foreground, span.0);
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    let _ = foreground;
    let start = if deferred { LayoutPrepopulate::start_deferred } else { LayoutPrepopulate::start };
    start(transaction.staging(), output, span, workers, allow_tmpfs)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn smt_preparation_workers(workers: usize, foreground: usize, bytes: usize) -> usize {
    if workers <= 4 || foreground != 16 || bytes < 512 << 20 {
        return workers;
    }
    let topology = bald_pool_topology::TopologySnapshot::current();
    let host = (topology.logical_cpus(), topology.logical_per_core(), topology.performance_cores());
    let full = host == (32, 2, None)
        && !bald_pool_topology::linux_hybrid_host()
        && bald_pool_topology::affinity_topology() == Some((32, 16));
    MEMORY_POLICY.smt_prepopulate_workers(workers, foreground, bytes, host, full)
}

/// A 16-worker link on a full 32-thread SMT host leaves a sibling idle per
/// core; let helpers there take the arena's page faults off the workers.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn start_arena_stock(inputs: usize, foreground: usize) {
    if foreground != 16 || inputs < 8192 {
        return;
    }
    let topology = bald_pool_topology::TopologySnapshot::current();
    let host = (topology.logical_cpus(), topology.logical_per_core(), topology.performance_cores());
    let full = host == (32, 2, None)
        && !bald_pool_topology::linux_hybrid_host()
        && bald_pool_topology::affinity_topology() == Some((32, 16));
    let (threads, bytes) = MEMORY_POLICY.smt_arena_stock(inputs, foreground, host, full);
    // Its helpers fault pages beside the workers: an explicit --threads bounds them.
    bald_arena_stock::stock(bald_execution::helpers(threads), bytes.div_ceil(bald_arena_stock::SIZE));
}

fn defer_output_until_inputs(foreground: usize) -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if bald_pool_topology::linux_hybrid_host() {
            return false;
        }
        let topology = bald_pool_topology::TopologySnapshot::current();
        let available = topology.logical_cpus();
        let inherited = bald_pool_topology::inherited_cpus().map_or(available, <[usize]>::len);
        MEMORY_POLICY.defer_output_until_inputs(
            foreground,
            available,
            inherited.max(available),
            topology.logical_per_core(),
            topology.performance_cores(),
        )
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = foreground;
        false
    }
}

/// A small command can still hide a substantial output behind either Rust's
/// many GC-able rlibs or a few enormous C++ archives. These shapes need much
/// tighter reservations than the giant-output route's 512-MiB floor.
fn compact_layout_prepopulate_mib(
    inputs: &[Input<'_>],
    primed: Option<&PrimedSizes>,
    lib_dirs: &[std::path::PathBuf],
    gc_sections: bool,
) -> Option<(usize, Option<usize>)> {
    match MEMORY_POLICY.compact_prepopulate(inputs.len(), gc_sections)? {
        CompactPrepopulateRoute::Gc => {
            let total_bytes =
                inputs.iter().fold(0u64, |bytes, input| bytes.saturating_add(input_size_estimate(primed, input)));
            MEMORY_POLICY.compact_gc_prepopulate_mib(inputs.len(), total_bytes).map(|mib| (mib, None))
        }
        route @ (CompactPrepopulateRoute::Archive | CompactPrepopulateRoute::ArchiveWide) => {
            // Non-GC links are much less predictable: restrict this route to
            // explicit large archives, the common winning shape.
            let archive_bytes = inputs.iter().fold(0u64, |bytes, input| {
                let path = match &input.kind {
                    InputKind::File(path) => std::path::Path::new(path.as_ref()),
                    InputKind::ScriptFile(file) => &file.path,
                    InputKind::Lib(name) => {
                        return bytes.saturating_add(library_archive_bytes(name, input.link_static, lib_dirs));
                    }
                    InputKind::NativeFile(_) | InputKind::Framework(_) => {
                        return bytes;
                    }
                };
                if !path.extension().is_some_and(|extension| extension == "a") {
                    return bytes;
                }
                bytes.saturating_add(std::fs::metadata(path).map(|metadata| metadata.len()).unwrap_or(0))
            });
            if matches!(route, CompactPrepopulateRoute::ArchiveWide) {
                MEMORY_POLICY.compact_archive_wide_prepopulate_mib(archive_bytes).map(|mib| (mib, None)).or_else(|| {
                    MEMORY_POLICY.held_archive_wide_prepopulate_mib(archive_bytes).map(|(mib, held)| (mib, Some(held)))
                })
            } else {
                MEMORY_POLICY.compact_archive_prepopulate_mib(archive_bytes).map(|mib| (mib, None))
            }
        }
    }
}

/// The archive a `-l` names, priced as GNU ld and ld.lld search for it:
/// each directory in turn, a shared library first unless linking statically.
/// Zero when it names a shared library or nothing.
fn library_archive_bytes(name: &str, link_static: bool, dirs: &[std::path::PathBuf]) -> u64 {
    let archive = |path: std::path::PathBuf| std::fs::metadata(path).ok().filter(std::fs::Metadata::is_file);
    if let Some(file) = name.strip_prefix(':') {
        let is_archive = std::path::Path::new(file).extension().is_some_and(|extension| extension == "a");
        return dirs.iter().find_map(|dir| archive(dir.join(file))).filter(|_| is_archive).map_or(0, |m| m.len());
    }
    for dir in dirs {
        if !link_static && archive(dir.join(format!("lib{name}.so"))).is_some() {
            return 0;
        }
        if let Some(metadata) = archive(dir.join(format!("lib{name}.a"))) {
            return metadata.len();
        }
    }
    0
}

/// GC links just above the compact route can still emit 100-140 MiB while
/// missing the giant route's runtime-tail gate. Their direct input volume
/// predicts the output tightly, and their extraction and layout work is long
/// enough to hide a bounded reservation. This is a fallback after both
/// established routes decline, so it cannot resize an already-covered link.
fn moderate_gc_prepopulate_mib(inputs: &[Input<'_>], primed: Option<&PrimedSizes>) -> Option<usize> {
    let input_count = inputs.len();
    let probe = MEMORY_POLICY.moderate_gc_probe(input_count)?;
    let (mut total_input_bytes, head_input_bytes) = match probe {
        ModerateGcProbe::Head { inputs: sample_inputs, min_bytes } => {
            // Qualifying links have dense direct objects at the front; nearby
            // shapes fail this endpoint without pricing their other inputs.
            let head = inputs
                .iter()
                .take(sample_inputs)
                .fold(0u64, |total, input| total.saturating_add(input_size_estimate(primed, input)));
            if head < min_bytes {
                return None;
            }
            (head, head)
        }
        ModerateGcProbe::Tail { inputs: sample_inputs, min_bytes, max_bytes } => {
            // The giant route already accepts the largest tails; the lower
            // bound keeps this fallback away from sparse-runtime commands.
            let tail = inputs
                .iter()
                .rev()
                .take(sample_inputs)
                .fold(0u64, |total, input| total.saturating_add(input_size_estimate(primed, input)));
            if !(min_bytes..max_bytes).contains(&tail) {
                return None;
            }
            (tail, 0)
        }
    };
    for (index, input) in inputs.iter().enumerate() {
        let already_priced = match probe {
            ModerateGcProbe::Head { inputs, .. } => index < inputs,
            ModerateGcProbe::Tail { inputs, .. } => index >= input_count - inputs,
        };
        if already_priced {
            continue;
        }
        total_input_bytes = total_input_bytes.saturating_add(input_size_estimate(primed, input));
    }
    MEMORY_POLICY.moderate_gc_prepopulate_mib(input_count, total_input_bytes, head_input_bytes)
}

pub fn live_file_section_bytes(files: &[FileRef], discarded: &[Option<Vec<bool>>]) -> u64 {
    live_file_section_bytes_known(files, discarded, None)
}

/// `live_file_section_bytes`, taking a file's dropped copied bytes from
/// `dropped` where known (COMDAT dedup sums its losing groups' parse-time
/// totals) instead of reading each discarded header.
fn live_file_section_bytes_known(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    dropped: Option<&[Option<u64>]>,
) -> u64 {
    // Parsing totalled each file's copied sections, so only discarded
    // sections' headers are read here.
    let ahead_on = bald_parallel_write::prefetch_ahead();
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let Some(mask) = discarded[fi].as_deref() else {
                return obj.copied_bytes;
            };
            if let Some(dropped) = dropped.and_then(|dropped| dropped[fi]) {
                debug_assert_eq!(dropped, header_dropped_bytes(obj, mask, false));
                return obj.copied_bytes - dropped;
            }
            obj.copied_bytes - header_dropped_bytes(obj, mask, ahead_on)
        })
        .sum()
}

/// The copied bytes `mask` drops from `obj`, read from its headers.
fn header_dropped_bytes(obj: &FileRef, mask: &[bool], ahead_on: bool) -> u64 {
    // Parse recorded the sizes densely: no scattered header reads.
    if let Some(sizes) = obj.section_sizes.for_headers(obj.sections) {
        let mut dropped = 0;
        for (si, &gone) in mask.iter().enumerate() {
            if gone && obj.sec_class.get(si).is_some_and(|c| c.copied()) {
                dropped += match sizes.get(si).copied().unwrap_or(u16::MAX) {
                    u16::MAX => obj.sections[si].sh_size,
                    size => u64::from(size),
                };
            }
        }
        return dropped;
    }
    // Discarded headers are a sparse subset: fetch them ahead.
    let mut dropped = 0;
    for (si, &gone) in mask.iter().enumerate() {
        if ahead_on && mask.get(si + 16) == Some(&true) {
            obj.prefetch_section_header(si + 16);
        }
        if gone && obj.sec_class.get(si).is_some_and(|c| c.copied()) {
            dropped += obj.sections[si].sh_size;
        }
    }
    dropped
}

/// Copied bytes of live sections that no merge can shrink. Unless ICF folds
/// or compression shrinks sections, the output holds at least this many.
/// Like `live_file_section_bytes`, only discarded sections' headers are read.
pub fn live_unmerged_section_bytes(files: &[FileRef], discarded: &[Option<Vec<bool>>]) -> u64 {
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let unmerged = obj.copied_bytes - obj.merge_bytes;
            let Some(mask) = discarded[fi].as_deref() else {
                return unmerged;
            };
            let dropped: u64 = (mask.iter().enumerate())
                .filter(|&(si, &gone)| gone && obj.sec_class.get(si).is_some_and(|c| c.copied()))
                .map(|(si, _)| &obj.sections[si])
                .filter(|shdr| shdr.sh_flags & bald_elf_types::SHF_MERGE == 0)
                .map(|shdr| shdr.sh_size)
                .sum();
            unmerged.saturating_sub(dropped)
        })
        .sum()
}

/// A lower bound of the image's section data after GC, before layout: the
/// live unmerged bytes, less the sixteenth that ICF or compression may save
/// and, with `omit_pubnames`, the GNU pubnames an in-place `--gdb-index`
/// leaves out; plus the `merged` bytes that merging is known to keep.
pub fn live_image_lower_bound(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    omit_pubnames: bool,
    merged: u64,
) -> usize {
    let bytes = live_unmerged_section_bytes(files, discarded);
    let pubnames = if omit_pubnames { live_gnu_pubnames_bytes(files, discarded) } else { 0 };
    usize::try_from(bytes - bytes / 16 - pubnames.min(bytes - bytes / 16) + merged).unwrap_or(0)
}

/// A lower bound on `.symtab` and `.strtab` bytes: an entry and a name for
/// each global defined in a live section or absolutely. Zero when symbols
/// may be dropped (`--strip-all`, `--discard-all`).
pub fn symbol_tail_lower_bound(
    keeps_symbols: bool,
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    globals: &[bald_resolve_types::Global<'_>],
) -> usize {
    if !keeps_symbols {
        return 0;
    }
    // Sixteen bytes, an ELF32 entry, bounds both classes.
    globals
        .par_iter()
        .filter_map(|global| {
            let bald_resolve_types::Definition::Section(at) = global.def else { return None };
            let file = files.get(at.file.index())?;
            let live = file.sym_real_section(at.sym.index()).is_none_or(|section| {
                discarded.get(at.file.index()).and_then(Option::as_deref).is_none_or(|mask| !mask[section.index()])
            });
            live.then(|| 16 + global.name().len() + 1)
        })
        .sum()
}

/// Live copied bytes, less GNU pubnames when `--gdb-index` omits them.
/// `dropped` is as in `live_file_section_bytes_known`.
pub fn live_output_bytes(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    omit_pubnames: bool,
    dropped: Option<&[Option<u64>]>,
) -> u64 {
    let pubnames = omit_pubnames.then(|| live_gnu_pubnames_bytes(files, discarded));
    live_file_section_bytes_known(files, discarded, dropped) - pubnames.unwrap_or(0)
}

/// Copied bytes of live `.debug_gnu_pubnames`/`.debug_gnu_pubtypes`, which
/// an in-place `--gdb-index` reads from the inputs instead of copying.
pub fn live_gnu_pubnames_bytes(files: &[FileRef], discarded: &[Option<Vec<bool>>]) -> u64 {
    files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let mask = discarded[fi].as_deref();
            // Both names are 19 bytes: the measured name length rules out
            // nearly every section without reading its header or name.
            const NAME_LEN: usize = b".debug_gnu_pubnames".len();
            (obj.sections.iter().enumerate())
                .filter(|&(si, shdr)| {
                    obj.sec_class.get(si).is_some_and(|c| c.copied())
                        && obj.sec_name_lens.get(si).and_then(|len| len.get()).is_none_or(|len| len == NAME_LEN)
                        && !mask.is_some_and(|mask| mask.get(si).copied().unwrap_or(false))
                        && bald_layout_bin_names::is_gnu_pubnames_section(obj.section_name(shdr))
                })
                .map(|(_, shdr)| shdr.sh_size)
                .sum::<u64>()
        })
        .sum()
}

pub fn build_primed_route_pool(workers: usize, empty_checks: bool) -> anyhow::Result<rayon::ThreadPool> {
    let pool =
        bald_execution::build(rayon::ThreadPoolBuilder::new().num_threads(workers).skip_empty_stealers(empty_checks))?;
    // Local pools may return from `build` before every worker is ready.
    pool.broadcast(|_| ());
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libraries_price_the_archive_the_search_finds() {
        let (shared, archives) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        std::fs::write(shared.path().join("libboth.so"), b"").unwrap();
        for name in ["libboth.a", "libplain.a", "exact.a"] {
            std::fs::write(archives.path().join(name), [0; 7]).unwrap();
        }
        let dirs = [shared.path().to_path_buf(), archives.path().to_path_buf()];
        assert_eq!(library_archive_bytes("plain", false, &dirs), 7);
        // A shared library earlier in the search wins unless linking statically.
        assert_eq!(library_archive_bytes("both", false, &dirs), 0);
        assert_eq!(library_archive_bytes("both", true, &dirs), 7);
        assert_eq!(library_archive_bytes(":exact.a", false, &dirs), 7);
        assert_eq!(library_archive_bytes("missing", false, &dirs), 0);
    }

    #[test]
    fn compact_riscv_seed_prices_actual_pool_width() {
        for (bytes, workers, compact) in [
            (4 << 20, 1, true),
            (12 << 20, 16, false),
            (12 << 20, 24, true),
            ((12 << 20) + 1, 24, false),
            (12 << 20, 96, true),
            (64 << 20, 96, false),
        ] {
            let storage = bald_input_storage::LinkStorage::new();
            let estimate = InputEstimate {
                bytes: Some(bytes),
                prefer_known_len: false,
                two_direct_files: false,
                small_dynamic_link: false,
            };
            assert_eq!(
                riscv_arena_seed(&storage, &[], estimate, workers).is_some(),
                compact,
                "bytes={bytes}, workers={workers}"
            );
        }
    }
    #[test]
    fn an_existing_output_path_keeps_its_preparation_policy() {
        let existing = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(existing.is_file());
        assert_eq!(compact_output_hold(1 << 30, &existing, true), None);
    }
}

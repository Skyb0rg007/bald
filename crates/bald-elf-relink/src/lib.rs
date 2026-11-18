//! ELF-specific guards around the shared fast-relink proof and map replay.
use anyhow::{Context as _, Result};
use bald_args_common::IcfArg;
use bald_args_elf::{DebugCompress, LinkArgs};
use bald_fast_relink_plan::{FastRelinkMiss, FastVerdict};
use bald_fast_relink_probe::{
    cached_fast_relink_with_routes, cached_fast_relink_within, cached_null_relink, renames_are_name_free,
};
use bald_input_cache_state as input_cache;
use bald_input_load::InputContext;
use bald_output_io::OutputTransaction;
use bald_timing::Timer;

mod ctf;
mod gdb;
mod icf;
mod map;
mod names;
mod unmoved;

pub struct Plan {
    lazy: Option<Box<bald_relink_lazy_patch::Patch>>,
    verdict: FastVerdict,
    map: Option<Vec<u8>>,
    mode: bald_output_io::OutputMode,
    endbr: Option<bald_elf_incr_endbr::Pending>,
    errata: Option<bald_elf_incr_errata::patch::Pending>,
    code_session: Option<std::sync::Arc<bald_relink_reuse::Session>>,
    replace: Option<bald_elf_replace_relink::Attempt>,
}

pub fn cached(context: &InputContext<'_>, args: &LinkArgs<'_, '_>) -> Plan {
    let cache = context.cache_read();
    let (mut verdict, lazy) = match bald_relink_lazy_patch::prepare(cache, args) {
        None => (prove(cache, args), None),
        Some(Ok(bald_relink_lazy_patch::Proved::Null(plan))) => (FastVerdict::Null(plan), None),
        Some(Ok(bald_relink_lazy_patch::Proved::Patch(patch))) => (FastVerdict::Null(Default::default()), Some(patch)),
        Some(Err(reason)) => (FastVerdict::Full(reason), None),
    };
    let renamed = match &verdict {
        FastVerdict::Null(plan) => plan.rename.as_ref(),
        FastVerdict::Patch(plan) => plan.cache.rename.as_ref(),
        FastVerdict::Full(_) => None,
    };
    if !args.elf.linking.ld_lld
        && let Some(rename) = renamed
        && ctf::prepare(context, &rename.renamed).is_err()
    {
        verdict = FastVerdict::Full(FastRelinkMiss::InputProofFailed);
    }
    names::prepare(cache, &mut verdict);
    if let FastVerdict::Patch(plan) = &mut verdict
        && !args.elf.linking.ld_lld
        && bald_elf_ctf::relink::prepare(context, &mut plan.output).is_err()
    {
        verdict = FastVerdict::Full(FastRelinkMiss::PatchProofFailed);
    }
    if let FastVerdict::Patch(plan) = &mut verdict {
        plan.output.lld = args.elf.linking.ld_lld;
    }
    // In GNU mode the rewrite request belongs only to the x86-64 emulation.
    // A proved patch already owns the current ELF bytes; no file read is needed.
    let rewrite_endbr = args.elf.linking.z_flags.cet.rewrite_endbr
        && (args.elf.linking.ld_lld
            || matches!(&verdict, FastVerdict::Patch(plan)
            if plan.output.files.first().is_some_and(|file|
                file.data.get(..6) == Some(b"\x7fELF\x02\x01") && file.data.get(18..20) == Some(b"\x3e\x00"))));
    let transforms = &args.elf.optimization;
    let code_session = (matches!(&verdict, FastVerdict::Patch(_))
        && !args.elf.output_kind.is_relocatable()
        && (rewrite_endbr || transforms.fix_cortex_a53_843419 || transforms.fix_cortex_a53_835769))
        .then(|| bald_relink_reuse::Session::open_proven(cache, "elf"))
        .flatten();
    // All native code transforms must extend the same authenticated root.
    // A component cannot replace another component's updates with its own tree.
    let mut code_tree =
        code_session.as_ref().and_then(|session| bald_relink_state_map::Tree::new(session, cache.loaded()?.code_root));
    if let FastVerdict::Patch(plan) = &mut verdict
        && plan.output.files.iter().any(|file| !file.protected_tails.is_empty())
        && !((transforms.fix_cortex_a53_843419 || transforms.fix_cortex_a53_835769)
            && code_tree.as_ref().is_some_and(|tree| bald_elf_incr_errata::tails::prove(cache, plan, tree)))
    {
        verdict = FastVerdict::Full(FastRelinkMiss::PatchProofFailed);
    }
    let mut endbr = None;
    if rewrite_endbr
        && !args.elf.output_kind.is_relocatable()
        && let FastVerdict::Patch(plan) = &mut verdict
    {
        endbr = code_session.as_ref().zip(code_tree.as_mut()).and_then(|(session, tree)| {
            bald_elf_incr_endbr::prepare(
                cache,
                plan,
                session.clone(),
                tree,
                transforms.branch_to_branch,
                !args.elf.layout.gc_sections && args.common.icf == IcfArg::None,
            )
        });
        if endbr.is_none() {
            verdict = FastVerdict::Full(FastRelinkMiss::LandingPadState);
        }
    }
    if let FastVerdict::Patch(plan) = &verdict
        && plan.output.files.iter().any(|file| !file.route_changes.is_empty())
    {
        verdict = FastVerdict::Full(FastRelinkMiss::LandingPadState);
    }
    let mut errata = None;
    if !args.elf.output_kind.is_relocatable()
        && (args.elf.optimization.fix_cortex_a53_843419 || args.elf.optimization.fix_cortex_a53_835769)
        && let FastVerdict::Patch(plan) = &mut verdict
    {
        let options = bald_elf_incr_errata::patch::Options {
            page: args.elf.optimization.fix_cortex_a53_843419,
            multiply: args.elf.optimization.fix_cortex_a53_835769,
            adr: args.elf.optimization.fix_cortex_a53_843419_adr,
        };
        let attempt = code_tree
            .as_mut()
            .ok_or(bald_elf_incr_errata::patch::Miss::State)
            .and_then(|tree| bald_elf_incr_errata::patch::prepare(cache, plan, options, tree));
        match attempt {
            Ok(pending) => errata = Some(pending),
            Err(miss) => {
                use bald_elf_incr_errata::patch::Miss;
                verdict = FastVerdict::Full(match miss {
                    Miss::State => FastRelinkMiss::ErratumState,
                    Miss::Proof => FastRelinkMiss::ErratumProof,
                    Miss::Capacity => FastRelinkMiss::ErratumCapacity,
                });
            }
        }
    }
    if let FastVerdict::Patch(plan) = &mut verdict
        && let Some(tree) = code_tree
        && let Some(loaded) = cache.loaded()
    {
        plan.cache.code_root = (tree.root() != loaded.code_root).then_some(tree.root());
    }
    // After a re-placing patch, the in-place patch's records describe
    // another image: a later edit is re-placed or linked in full, but for
    // one that changes only what no patch has moved (`unmoved`), in a link
    // that keeps no record of the code beside it.
    let recorded = rewrite_endbr
        || transforms.fix_cortex_a53_843419
        || transforms.fix_cortex_a53_835769
        || args.common.map_file.is_some();
    if let FastVerdict::Patch(plan) = &verdict
        && bald_elf_replace_relink::active(cache)
        && (recorded || !unmoved::holds(cache, plan))
    {
        verdict = FastVerdict::Full(FastRelinkMiss::PatchProofFailed);
    }
    let mut map = None;
    if args.common.map_file.is_some() && !matches!(verdict, FastVerdict::Full(_)) {
        map = bald_relink_artifact::load(cache).and_then(|bytes| match &verdict {
            FastVerdict::Null(plan) if plan.rename.is_none() => Some(bytes),
            FastVerdict::Patch(plan) if plan.cache.rename.is_none() => map::rewrite(&bytes, plan),
            FastVerdict::Full(_) | FastVerdict::Null(_) | FastVerdict::Patch(_) => None,
        });
        if map.is_none() {
            verdict = FastVerdict::Full(FastRelinkMiss::MapNeedsRebuild);
        }
    }
    let replace = match bald_elf_replace_relink::prepare(context, args, &verdict) {
        Ok(attempt) => Some(attempt),
        Err(Some(reason)) if args.common.stats => {
            eprintln!("bald: incremental re-place not tried: {reason}");
            None
        }
        Err(_) => None,
    };
    if matches!(verdict, FastVerdict::Full(_)) && replace.is_none() {
        bald_relink_artifact::forget(context);
    }
    Plan {
        lazy,
        verdict,
        endbr,
        errata,
        code_session,
        replace,
        map,
        mode: if args.elf.output_kind.is_relocatable() {
            bald_output_io::OutputMode::Regular
        } else {
            bald_output_io::OutputMode::Executable
        },
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
fn prove(cache: input_cache::CacheRead<'_>, args: &LinkArgs<'_, '_>) -> FastVerdict {
    let verdict = if args.elf.optimization.balanced_order.enabled() {
        cached_null_relink(cache, &args.common.inputs, FastRelinkMiss::OrderingInputsChanged)
    } else if args.elf.dynamic.version_exports_section.is_some() {
        // Discarded .exports bytes determine visibility and version metadata.
        // Reject both byte patches and re-placement when their input changes.
        cached_null_relink(cache, &args.common.inputs, FastRelinkMiss::InputProofFailed)
    } else if args.elf.diagnostics.debug_names {
        cached_null_relink(cache, &args.common.inputs, FastRelinkMiss::PatchProofFailed)
    } else if bald_elf_replace_relink::active(cache) {
        // After a re-placing patch few edits are patched in place
        // (`unmoved`): the proof of one is made only of the few bytes such
        // an edit changes, and of more only that nothing changed.
        let routes = args.elf.linking.z_flags.cet.rewrite_endbr && !args.elf.output_kind.is_relocatable();
        match cached_fast_relink_within(cache, &args.common.inputs, routes, unmoved::MOST) {
            FastVerdict::Full(
                FastRelinkMiss::InspectionBytePolicy { .. } | FastRelinkMiss::InspectionFilePolicy { .. },
            ) => cached_null_relink(cache, &args.common.inputs, FastRelinkMiss::PatchProofFailed),
            verdict => verdict,
        }
    } else {
        cached_fast_relink_with_routes(
            cache,
            &args.common.inputs,
            args.elf.linking.z_flags.cet.rewrite_endbr && !args.elf.output_kind.is_relocatable(),
        )
    };
    if !renames_are_name_free(&verdict, cache.chroot()) {
        return FastVerdict::Full(FastRelinkMiss::InputProofFailed);
    }
    // Content and section sizes are inputs to balanced ordering. A patch
    // preserves yesterday's layout, whereas unchanged inputs can still reuse it.
    // Erratum sites depend on instruction bytes, so a code edit that keeps
    // the layout can still need new stubs (or leave stale ones).
    match verdict {
        FastVerdict::Patch(_) if args.elf.layout.android_packed_relocs => {
            FastVerdict::Full(FastRelinkMiss::PatchProofFailed)
        }
        FastVerdict::Patch(_) if args.elf.diagnostics.debug_names => {
            FastVerdict::Full(FastRelinkMiss::PatchProofFailed)
        }
        // Partial links copy unresolved relocation fields. Size drift also
        // changes emitted symbols and relocation offsets, so it needs
        // partial-output metadata repair rather than final-image transplants.
        FastVerdict::Patch(plan) if args.elf.output_kind.is_relocatable() && plan.output.resizes() => {
            FastVerdict::Full(FastRelinkMiss::PatchProofFailed)
        }
        FastVerdict::Patch(_) if args.elf.optimization.balanced_order.enabled() => {
            FastVerdict::Full(FastRelinkMiss::OrderingInputsChanged)
        }
        // A changed jump edge can leave unchanged callers threaded through
        // yesterday's destination. Ordinary body edits preserve this proof.
        FastVerdict::Patch(plan)
            if args.elf.optimization.branch_to_branch && plan.output.files.iter().any(|file| file.branches_changed) =>
        {
            FastVerdict::Full(FastRelinkMiss::PatchProofFailed)
        }
        // Identical code folding is decided by section contents.
        FastVerdict::Patch(plan) if args.common.icf != IcfArg::None && !icf::unchanged(&plan) => {
            FastVerdict::Full(FastRelinkMiss::FoldingInputsChanged)
        }
        // Allocated input bodies cannot enter compressed output sections.
        // Use member-composed facts rather than an option-wide prohibition.
        FastVerdict::Patch(plan)
            if (!args.elf.layout.compress_rules.is_empty()
                && plan.output.files.iter().any(|file| file.facts().non_alloc_content()))
                || (args.elf.layout.compress_debug != DebugCompress::None
                    && (args.elf.output_kind.is_relocatable() || plan.output.changes_debug_sections())) =>
        {
            FastVerdict::Full(FastRelinkMiss::CompressedOutputChanged)
        }
        // A patch rewrites changed sections but not the index built from them.
        FastVerdict::Patch(plan) if args.elf.diagnostics.gdb_index && gdb::changed(&plan, args) => {
            FastVerdict::Full(FastRelinkMiss::GdbIndexChanged)
        }
        // A patch re-relocates changed sections, writing addends back into
        // dynamic-relocation places, cannot move a section that stopped being
        // all zeros out of BSS, nor the emitted relocations past a resize.
        // (riscv64's default is safe: it relocates no riscv64 section.)
        FastVerdict::Patch(plan)
            if args.elf.layout.content.zero_to_bss
                || args.elf.layout.content.apply_dynamic_relocs == Some(false)
                || (args.elf.optimization.emit_relocs && plan.output.resizes()) =>
        {
            FastVerdict::Full(FastRelinkMiss::PatchProofFailed)
        }
        verdict => verdict,
    }
}

/// Runs a re-placing patch on as many workers as the image has megabytes.
/// The process's own pool has one for every core, and starting those cost
/// a small link's patch 8 ms of its 12, more than its full link takes.
fn sized<R: Send>(output: &std::path::Path, run: impl FnOnce() -> R + Send) -> R {
    let megabytes = std::fs::metadata(output).map_or(usize::MAX, |file| (file.len() >> 20) as usize);
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let few = megabytes < cores && rayon::current_thread_index().is_none();
    match few.then(|| rayon::ThreadPoolBuilder::new().num_threads(megabytes.max(1)).build().ok()).flatten() {
        Some(pool) => pool.install(run),
        None => run(),
    }
}

#[expect(clippy::too_many_arguments, reason = "Completes the fast-relink inputs with optional map output")]
pub fn complete(
    context: &InputContext<'_>,
    cache: input_cache::CacheCommit<'_>,
    plan: Plan,
    output: &std::path::Path,
    map: Option<&std::path::Path>,
    transaction: &OutputTransaction,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    stats: bool,
    timer: &mut Timer,
) -> Option<Result<()>> {
    if let Some(lazy) = plan.lazy {
        let warnings = lazy.warnings().to_vec();
        match lazy.apply(cache, output, transaction) {
            Ok(()) => {
                for warning in warnings {
                    diagnostics.replay_warning(&warning);
                }
                if stats {
                    eprintln!("bald: relink strategy: lazy data patch; cold output retained");
                }
                timer.phase("patch-link");
                return Some(Ok(()));
            }
            Err(error) => {
                let _ = transaction.discard(output);
                if stats {
                    eprintln!("bald: lazy patch declined: {error}");
                }
                cache.read().recover();
                return None;
            }
        }
    }
    if let Some(attempt) = &plan.replace {
        match sized(output, || bald_elf_replace_relink::run(attempt, context, cache, output, transaction, timer)) {
            Ok(()) => return Some(Ok(())),
            Err(reason) => {
                // What the attempt cost before the full link.
                timer.phase("replace-declined");
                if stats {
                    eprintln!("bald: incremental re-place declined: {reason}");
                }
            }
        }
    }
    let null = matches!(&plan.verdict, FastVerdict::Null(_));
    let result = bald_fast_relink::complete_fast_relink_mode(
        cache,
        plan.verdict,
        output,
        transaction,
        plan.mode,
        diagnostics,
        stats,
        timer,
    );
    let Some(result) = result else {
        // The output restored for a patch that was then refused is written
        // over like any other: its pages are in memory, where a fresh file's
        // are yet to be made (a 3 GB Rust image: 0.9 s for 1.5).
        cache.read().recover();
        return None;
    };
    Some(result.and_then(|()| {
        let mut code_changed = false;
        if let Some(pending) = plan.endbr {
            if stats {
                eprintln!("bald: incremental landing-pads: checked {} heads", pending.checked_heads());
            }
            let _ = pending.record();
            code_changed = true;
        }
        if let Some(pending) = plan.errata {
            if stats {
                eprintln!("bald: incremental errata: scanned {} bytes", pending.checked_bytes());
            }
            code_changed |= pending.changed();
        }
        if code_changed && let Some(session) = plan.code_session {
            session.save();
        }
        if let Some(map) = map {
            bald_relink_artifact::replay(
                cache.read(),
                output,
                map,
                plan.map.as_deref().context("the recorded map became unavailable")?,
                transaction,
            )?;
        }
        if null {
            bald_elf_replace_relink::verified::preserve_null(cache);
        }
        Ok(())
    }))
}

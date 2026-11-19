mod capacity;
use bald_elf_replace_complete as complete;
mod exports;
pub mod verified;
use bald_args_elf::{LinkArgs, OutputKind};
use bald_elf_replace::{Changed, Options, Refused};
use bald_elf_replace_object::Object;
use bald_elf_replace_state::{State, beside as state_path};
use bald_fast_relink_plan::{FastRelinkMiss, FastVerdict, ForeignChanges, ForeignVerdict};
use bald_input_cache_state::{CacheCommit, CacheRead};
use bald_input_load::InputContext;
pub struct Attempt {
    began: std::time::Instant,
    changes: ForeignChanges,
    state: Option<bald_elf_replace_state::Fetching>,
    gc: bool,
    relax: bool,
    lld: bool,
    dead_reloc: Vec<(String, u64)>,
    miss: FastRelinkMiss,
    stats: bool,
    shuffled: bool,
    localizes: bool,
    named_order: bool,
    shared: bool,
    /// The link folds identical sections.
    icf: bool,
    /// The link rewrites code by what its bytes are: branches to branches; errata or landing pads.
    coded: (bool, bool),
    /// Only those no symbol of which has its address taken (`--icf=safe`).
    icf_safe: bool,
    property_options: bald_elf_replace_properties::Options,
    provided: rustc_hash::FxHashSet<Vec<u8>>,
    required: rustc_hash::FxHashSet<Vec<u8>>,
    /// The object files the command line names outright, which the link
    /// loads whatever asks for them: by their keys.
    eager: rustc_hash::FxHashMap<String, usize>,
    exports: Option<std::sync::Arc<exports::Policy>>,
    /// The link's version script, which makes the names it does not keep
    /// global local.
    script: Option<std::sync::Arc<bald_version_script::VersionScript>>,
}
/// Whether a re-placing patch changed the output since its full link: the
/// in-place patch's records then describe another image.
pub fn active(cache: CacheRead<'_>) -> bool {
    cache
        .loaded()
        .zip(cache.cache_path())
        .is_some_and(|(loaded, path)| State::blocks_in_place(&state_path(path), &loaded.generation, loaded.out_size))
}
/// The relink's changed inputs, if the in-place patch declined in a way the
/// re-placing patch may handle; else why not, when it is worth saying.
pub fn prepare(
    context: &InputContext<'_>,
    args: &LinkArgs<'_, '_>,
    verdict: &FastVerdict,
) -> Result<Attempt, Option<String>> {
    let elf = args.elf;
    if !elf.linking.incremental {
        if matches!(verdict, FastVerdict::Full(_)) {
            bald_elf_replace_spaced::rested(context.cache_read().cache_path());
        }
        return Err(None);
    }
    // Read before this link's record replaces it.
    let previous = bald_elf_replace_churn::exchange(context.cache_read());
    let spaced = || bald_elf_replace_spaced::Record::of(context.cache_read().cache_path());
    let FastVerdict::Full(miss) = verdict else {
        if matches!(verdict, FastVerdict::Patch(_)) && bald_elf_replace_admit::refusal(args).is_some() {
            spaced().served();
        }
        return Err(None);
    };
    let began = bald_elf_replace_spaced::begin();
    // A unit swapped for another leaves the list as long: no rename then.
    let churned = matches!(miss, FastRelinkMiss::CommandChanged | FastRelinkMiss::ManifestRejected);
    if !churned
        && !matches!(
            miss,
            FastRelinkMiss::PatchProofFailed
                | FastRelinkMiss::FoldingInputsChanged
                | FastRelinkMiss::InspectionBytePolicy { .. }
                | FastRelinkMiss::InspectionFilePolicy { .. }
                | FastRelinkMiss::ResizeCountPolicy { .. }
        )
    {
        return Err(Some(format!("the relink needs a full link ({miss:?})")));
    }
    if let Some(why) = bald_elf_replace_admit::refusal(args) {
        spaced().unserved();
        return Err(Some(why.into()));
    }
    if let Some((refused, left)) = spaced().skips() {
        return Err(Some(format!("its last {refused} attempts were refused: {left} more links before the next")));
    }
    let shared = elf.output_kind == OutputKind::Shared;
    let script = elf.dynamic.version_script.clone().map(std::sync::Arc::new);
    let exports = exports::Policy::of(elf, script.clone()).map(std::sync::Arc::new);
    let mut required = rustc_hash::FxHashSet::default();
    if matches!(
        miss,
        FastRelinkMiss::InspectionBytePolicy { .. }
            | FastRelinkMiss::InspectionFilePolicy { .. }
            | FastRelinkMiss::ResizeCountPolicy { .. }
    ) {
        capacity::image_supported(context.cache_read()).map_err(Some)?;
    }
    required.insert(args.common.entry_name().to_vec());
    for name in args.common.init.iter().chain(elf.linking.fini.iter()) {
        required.insert(name.as_bytes().to_vec());
    }
    for name in &elf.dynamic.undefined {
        required.insert(name.as_bytes().to_vec());
    }
    for (_, name) in &elf.dynamic.defsym_aliases {
        required.insert(name.as_bytes().to_vec());
    }
    let outright = |(at, input): (usize, &bald_args_common::Input<'_>)| {
        use bald_args_common::InputKind::{File, Framework, Lib, NativeFile, ScriptFile};
        match &input.kind {
            File(path) if !input.lazy => Some((bald_elf_replace_old::stable(path), at)),
            File(_) | NativeFile(_) | ScriptFile(_) | Lib(_) | Framework(_) => None,
        }
    };
    let inputs = args.common.inputs.iter().enumerate().filter_map(outright);
    let eager = bald_elf_replace_demand::order::eager_positions(inputs);
    let read = context.cache_read();
    let fetch = |(loaded, path): (&bald_input_cache_format::Loaded<'_>, _)| {
        State::fetch(state_path(path), loaded.generation, loaded.out_size)
    };
    let state = read.loaded().zip(read.cache_path()).map(fetch);
    let attempt = |changes| Attempt {
        began,
        changes,
        state,
        gc: elf.layout.gc_sections,
        relax: elf.optimization.relax,
        lld: elf.linking.ld_lld,
        dead_reloc: elf.linking.z_flags.dead_reloc.clone(),
        miss: *miss,
        stats: args.common.stats,
        localizes: elf.output_kind == OutputKind::Pie
            || elf.linking.ld_lld
            || shared
            || elf.linking.export_dynamic
            || elf.dynamic.dynamic_list.is_some()
            || elf.dynamic.version_script.is_some(),
        shared,
        icf: args.common.icf != bald_args_common::IcfArg::None,
        coded: (
            elf.optimization.branch_to_branch,
            (elf.optimization.fix_cortex_a53_843419 || elf.optimization.fix_cortex_a53_835769)
                || elf.linking.z_flags.cet.rewrite_endbr,
        ),
        icf_safe: args.common.icf == bald_args_common::IcfArg::Safe,
        property_options: bald_elf_replace_properties::Options::of(elf),
        named_order: elf.layout.section_order == bald_args_elf::SectionOrder::SortByName,
        shuffled: matches!(
            elf.layout.section_order,
            bald_args_elf::SectionOrder::Shuffle(_) | bald_args_elf::SectionOrder::ShuffleMatching(_)
        ),
        required: required.clone(),
        eager: eager.clone(),
        exports: exports.clone(),
        script: script.clone(),
        provided: elf
            .dynamic
            .extraction_definitions
            .iter()
            .filter(|(_, _, provide, _)| *provide)
            .map(|(name, _, _, _)| name.clone())
            .collect(),
    };
    if churned {
        // A dependency file would list the cached link's inputs.
        if args.common.dependency_file.is_some() {
            return Err(Some("a dependency file needs a full link".into()));
        }
        return bald_elf_replace_churn::churned(context.cache_read(), previous, &args.common.inputs)
            .map(attempt)
            .map_err(|reason| Some(format!("the relink needs a full link: {reason}")));
    }
    match bald_fast_relink_probe::cached_replace_relink(context.cache_read(), &args.common.inputs) {
        ForeignVerdict::Changed(changes) => Ok(attempt(changes)),
        ForeignVerdict::Full(miss) => {
            spaced().refused(began.elapsed());
            Err(Some(format!("its changed inputs: {miss:?}")))
        }
        ForeignVerdict::Null(_) => Err(None),
    }
}
/// Commit the cache for `changes`, whose output the patch rewrote at `dirty`.
fn commit(cache: CacheCommit<'_>, changes: &ForeignChanges, dirty: &[std::ops::Range<usize>]) {
    match &changes.churn {
        Some(churn) => bald_elf_replace_churn::commit(cache, changes, churn, dirty),
        None => bald_fast_relink_commit::commit_foreign(cache, changes, dirty),
    }
}
/// Patch the output and commit, or say why the link must run in full.
pub fn run(
    attempt: &Attempt,
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    output: &std::path::Path,
    transaction: &bald_output_io::OutputTransaction,
    timer: &mut bald_timing::Timer,
) -> Result<(), String> {
    bald_elf_replace_elf::KEEPS_CALLS.store(attempt.shared, std::sync::atomic::Ordering::Relaxed);
    let placed = place(attempt, context, cache, output, transaction, timer);
    // Read now: the attempt may have noted something beside it.
    let spaced = bald_elf_replace_spaced::Record::of(context.cache_read().cache_path());
    match &placed {
        Ok(()) => spaced.placed(attempt.began.elapsed()),
        Err(reason) => spaced.refused_for(attempt.began.elapsed(), reason),
    }
    placed
}

fn place(
    attempt: &Attempt,
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    output: &std::path::Path,
    transaction: &bald_output_io::OutputTransaction,
    timer: &mut bald_timing::Timer,
) -> Result<(), String> {
    timer.phase("replace-prove");
    let read = cache.read();
    let loaded = read.loaded().ok_or("the cache is unreadable")?;
    let size = std::fs::metadata(output).map_or(0, |meta| meta.len() as usize);
    let loose = bald_elf_replace_old::loose(&attempt.changes);
    bald_elf_replace_old::sooner(loose, size, bald_elf_replace_old::rustc(loaded))?;
    let loose = |file: &&bald_fast_relink_plan::ChangedInput| !file.data.starts_with(b"!<arch>\n");
    bald_elf_replace_old::fewer(attempt.changes.files.iter().filter(loose).count(), size, loaded)?;
    let cache_path = read.cache_path().ok_or("no relink cache")?;
    let state = attempt.state.as_ref().map_or(Ok(None), bald_elf_replace_state::Fetching::take)?;
    let remembered = if state.is_none() { verified::load(cache_path, loaded) } else { Vec::new() };
    if attempt.stats && !remembered.is_empty() {
        eprintln!("bald: archive member proofs: {} retained hashes", remembered.len());
    }
    let noted = if state.is_none() { verified::noted(cache_path, loaded) } else { Vec::new() };
    if attempt.stats && !noted.is_empty() {
        eprintln!("bald: archive member hashes: {} noted by the link", noted.len());
    }
    let remembered: Vec<(String, u64)> = remembered.into_iter().chain(noted).collect();
    let file =
        std::fs::OpenOptions::new().read(true).write(true).open(output).map_err(|_| "the output cannot be opened")?;
    // SAFETY: the output, whose identity the relink proof checked; the
    // patch reads it before it writes anything.
    let map = unsafe { memmap2::Mmap::map(&file) }.map_err(|_| "the output cannot be mapped")?;
    let image: &[u8] = &map;
    // What kept each member of the image's tables, if its link collected
    // unused sections.
    bald_elf_replace_zeroed::load(cache_path, &loaded.generation);
    let kept = bald_elf_replace_kept::Kept::read(cache_path, &loaded.generation).filter(|_| attempt.gc);
    let kept = kept.map(std::sync::Arc::new);
    let reach = bald_elf_replace_reach::Reach::read(cache_path, &loaded.generation).filter(|_| attempt.gc);
    capacity::check(image, state.as_ref(), &attempt.changes, (attempt.gc, kept.as_ref()))?;
    // What identical code folding put where, which the image does not show.
    let folds = if attempt.icf {
        bald_elf_replace_folds::Folds::read(cache_path, &loaded.generation)?.map(std::sync::Arc::new)
    } else {
        None
    };
    let shelf = bald_elf_replace_inputs::Shelf::new(
        loaded,
        &attempt.changes,
        state.as_ref(),
        cache.name_hash_keys().ok_or("no cache name keys")?,
        context,
    )
    .of_image(image, &attempt.eager);
    let tables = std::cell::OnceCell::new();
    bald_elf_replace_demand::preflight(
        state.as_ref(),
        &attempt.changes,
        &shelf,
        cache.name_hash_keys().ok_or("no cache name keys")?,
        &tables,
    )?;
    // One reading of the image's tables serves finding what changed and
    // placing it.
    // Null archive edits recover no old owner, so they never load this proof.
    // Every real cache owner shares one generation-checked lazy result.
    let hidden_call_proof = std::sync::OnceLock::new();
    let load_hidden_calls =
        || hidden_call_proof.get_or_init(|| bald_elf_replace_state::calls::read(cache_path, &loaded.generation));
    let has_hidden_calls = || load_hidden_calls().as_ref().is_ok_and(|proof| !proof.is_empty());
    let mut parsed = bald_elf_replace_image::Image::parse(image)?;
    parsed.folds = folds;
    parsed.kept = kept;
    let call_metadata = !attempt.lld && !attempt.shared && parsed.pie && parsed.symtab.is_some();
    if call_metadata {
        parsed.has_gnu_hidden_calls = Some(&has_hidden_calls);
    }
    let (inputs, verified) =
        bald_elf_replace_old::changed_objects(loaded, &parsed, state.as_ref(), &attempt.changes, &remembered)?;
    let empty_hidden_calls = bald_elf_replace_state::calls::Proof::default();
    let hidden_call_targets = if call_metadata && !inputs.is_empty() {
        // Retain the original admission/error order, including state-only edits.
        load_hidden_calls().as_ref().map_err(Clone::clone)?
    } else {
        &empty_hidden_calls
    };
    let verified: Vec<_> = remembered.into_iter().chain(verified).collect();
    // A changed archive may contain no live edits. Preserve that null proof
    // even on an image without the tables a real re-placement requires.
    if !inputs.is_empty() {
        capacity::supports(image)?;
    }
    timer.phase("replace-inputs");
    if inputs.is_empty() {
        drop(parsed);
        drop(map);
        commit(cache, &attempt.changes, &[]);
        if let Some(mut state) = state {
            state.remember(verified);
            state.save(cache_path);
        } else if !verified.is_empty() {
            let mut ledger = State::default();
            ledger.remember(verified);
            verified::save(cache, loaded, &ledger.unchanged);
        }
        bald_input_cache_state::set_recent_fast_relink_best_effort(cache, true);
        timer.phase("null-link");
        return Ok(());
    }
    // A quiet edit of objects laid out before is written where they are, unless the link reads code.
    let read = attempt.icf || attempt.coded.0 || attempt.coded.1 || attempt.changes.churn.is_some();
    if let Some(quiet) = bald_elf_replace_again::plan(&parsed, state.as_ref(), &inputs, read) {
        // (The output is staged only with no mapping of it left.)
        drop((tables, parsed));
        drop(shelf);
        drop(map);
        return quiet.apply(state.unwrap_or_default(), (&file, output, transaction), (cache, &attempt.changes), timer);
    }
    bald_elf_replace_old::tried(&inputs, (image.len(), loaded, cache_path), attempt.coded.0, state.as_ref())?;
    let mut changed = Vec::with_capacity(inputs.len());
    let keys = cache.name_hash_keys().ok_or("no cache name keys")?;
    let mut visibility = bald_elf_replace_imports::Visibility::default();
    for input in inputs {
        let object = Object::parse_in(input.data, &shelf.copies)?;
        bald_elf_replace_imports::visibility(loaded, &input.key, &object, keys, &mut visibility);
        changed.push(Changed { key: input.key, hash: input.hash, object, old: input.old });
    }
    let provided = shelf.others.script_names()?;
    for c in &changed {
        for (i, symbol) in c.object.symbols.iter().enumerate() {
            let name = c.object.symbol_name(i);
            if symbol.binding() != bald_elf_types::STB_LOCAL
                && (attempt.provided.contains(name) || provided.contains(name))
            {
                return Err("an edited script-provided binding needs a full link".into());
            }
        }
    }
    // Under `--icf=safe` a function whose address is taken is folded with
    // nothing. One the link folded that a changed object now takes the
    // address of would be two functions at one address.
    if let Some(folds) = parsed.folds.as_deref().filter(|_| attempt.icf_safe) {
        let taken =
            |c: &Changed<'_>| c.old.present.is_none() && significant(&c.object).any(|name| folds.named(name).is_some());
        if changed.iter().any(taken) {
            return Err("an edit takes the address of a function the link folded".into());
        }
    }
    let moved =
        |name: &bald_elf_replace_state::Name| (name.body != name.address).then(|| (name.name.clone(), name.address));
    parsed.pinned =
        state.iter().flat_map(|state| &state.objects).flat_map(|o| o.names.iter().filter_map(moved)).collect();
    if attempt.localizes {
        parsed.localized = bald_elf_replace_localized::resolver(&parsed, loaded, state.as_ref(), keys);
    }
    // Each thread's block is as large as the order of its variables makes
    // it, with the padding between them: the loader reads that size.
    if attempt.shuffled && parsed.tls.is_some() {
        return Err("a shuffled link orders thread-local data afresh".into());
    }
    let named = changed.len();
    let mut movable = rustc_hash::FxHashSet::default();
    let mut template = None;
    let mut round = 0;
    // The imports no section the patch keeps turned out to use: those it
    // would add, and those of earlier patches.
    let settled = std::cell::RefCell::new((Vec::new(), Vec::new(), Vec::new()));
    let (mut patched, bounds_unused) = loop {
        // Before the unchanged inputs are read: a full link is the answer.
        let grows = attempt.exports.as_ref().is_some_and(|policy| policy.grows);
        let mut exported = rustc_hash::FxHashSet::default();
        if let Some(policy) = &attempt.exports {
            exported.extend(policy.added(&parsed, &changed)?);
        }
        let hidden = visibility.prove(
            &parsed,
            &shelf,
            keys,
            &|name| attempt.exports.as_ref().is_some_and(|p| p.exports(name, true)),
            attempt.lld,
        )?;
        let complete::Completed { changed: all, mut unused, wanted } =
            complete::complete(loaded, &parsed, state.as_ref(), std::mem::take(&mut changed), &shelf, &tables, grows)?;
        changed = all;
        // Completion and movement can admit owners after the initial inputs.
        for input in &mut changed {
            input.old.gnu_calls.retain(|key| hidden_call_targets.contains(key));
        }
        bald_elf_replace_imports::defined(&hidden, &changed)?;
        visibility.kept(&parsed, keys, &changed, &shelf, &tables, attempt.exports.is_some() || !attempt.gc)?;
        // A shared library's thread-locals are found through the loader: x86-64
        // code reads the slots its link made (`resolve`); no patch places such data.
        let followed = parsed.elf.header.machine == bald_elf_types::EM_X86_64;
        let reads = |c: &Changed<'_>| {
            !followed && c.object.symbols.iter().any(|s| s.kind() == bald_elf_types::STT_TLS)
                || c.object.elf.sections.iter().any(|s| s.flags & bald_elf_types::SHF_TLS != 0)
        };
        if attempt.shared && changed.iter().any(reads) {
            return Err("a shared library's thread-local data needs a full link".into());
        }
        // The section's name is not among what the cache keeps of it.
        let thread_local = |c: &Changed<'_>| {
            c.old.present.is_none() && c.object.elf.sections.iter().any(|s| s.flags & bald_elf_types::SHF_TLS != 0)
        };
        if attempt.named_order && changed.iter().any(thread_local) {
            return Err("a link that sorts sections by name places a changed object's thread-local data afresh".into());
        }
        bald_elf_replace_writable::preflight(&changed, attempt.gc)?;
        bald_elf_replace_demand::order::unchanged(
            (loaded, &shelf),
            &parsed,
            state.as_ref(),
            &changed,
            (keys, &attempt.eager),
        )?;
        let known = state.as_ref().map(|s| s.bounds_unused);
        let removable = state.as_ref().map_or(&[][..], |s| &s.imports);
        let complete::Bindings { bounds_unused, mut imports, mut unimported } =
            complete::transitions(&parsed, &changed, &shelf, &tables, known, &wanted, removable, attempt.localizes)?;
        imports.retain(|import| !settled.borrow().0.contains(&import.name));
        unimported.extend(settled.borrow().1.iter().cloned());
        unused.retain(|name| !attempt.required.contains(name));
        if let Some(policy) = attempt.exports.as_ref().filter(|_| changed.len() > named) {
            exported.extend(policy.added(&parsed, &changed[named..])?);
        }
        timer.phase("replace-scan");
        if attempt.stats {
            let bytes: usize = changed.iter().map(|c| c.object.elf.data.len()).sum();
            eprintln!(
                "bald: incremental re-place: {} objects changed, {} added from unchanged inputs, {} MB, after {:?}",
                named,
                changed.len() - named,
                bytes >> 20,
                attempt.miss
            );
        }
        if attempt.lld {
            bald_elf_replace_ctf::unchanged(&parsed.elf, loaded, &changed)?;
        }
        let (gc, mut exports) = (attempt.gc, grows.then_some(exported));
        // GNU's RISC-V links export, from an image the loader binds, what
        // live code loads through the GOT, and no new name otherwise.
        let loader = parsed.elf.segments.iter().any(|segment| segment.kind == bald_elf_types::PT_INTERP)
            || parsed.dynamic.as_ref().is_some_and(|dynamic| dynamic.get(bald_elf_types::DT_NEEDED as u64).is_some());
        let riscv = parsed.elf.header.machine == bald_elf_types::EM_RISCV;
        if riscv {
            complete::loads::attributes(&parsed, &changed, (&shelf, &tables), attempt.lld)?;
        }
        let loads = riscv && loader && !attempt.lld && !attempt.shared;
        if loads && attempt.exports.is_none() {
            exports = Some(rustc_hash::FxHashSet::default());
        }
        let stands = |name: &[u8]| {
            let policy =
                |policy: &std::sync::Arc<exports::Policy>| policy.exports(name, true) || policy.exports(name, false);
            if attempt.exports.as_ref().is_some_and(policy) {
                return Ok(true);
            }
            complete::loads::stands(loaded, &parsed, state.as_ref(), &changed, (&shelf, &tables), (name, attempt.gc))
        };
        let (hidden, localized) =
            exports::Policy::hidden(attempt.exports.as_deref(), attempt.lld, parsed.dynsym.is_some(), &changed);
        let scripted = exports::scripted(attempt.script.as_ref(), &changed);
        let exported = exports.clone().unwrap_or_default();
        let (added, gone): (Vec<_>, _) =
            (imports.iter().map(|import| import.name.clone()).collect(), unimported.clone());
        // A link that collects unused sections imports a name only for a
        // section it keeps, which the patch knows once it is planned.
        let kept = |objects: &[(&Object<'_>, &bald_elf_replace_plan::Old)], plan: &bald_elf_replace_plan::Plan| {
            let roots = (&exported, &attempt.required);
            let unnamed = bald_elf_replace_imports::kept::unnamed(&parsed, &changed, &shelf, roots);
            let kept = bald_elf_replace_resolve::kept::names(objects, plan, &unnamed);
            let names = (added.as_slice(), removable, gone.as_slice());
            let found =
                bald_elf_replace_imports::kept::settle(&parsed, &changed, &shelf, (&kept, reach.as_ref()), names)?;
            let mut settled = settled.borrow_mut();
            settled.2 = found.used;
            if found.dead.is_empty() && found.lost.is_empty() {
                return Ok(());
            }
            settled.0.extend(found.dead);
            settled.1.extend(found.lost);
            Err(Refused::Retry)
        };
        let options = Options {
            name_keys: shelf.keys,
            hidden_call_targets,
            hidden,
            localized: localized.into_iter().collect(),
            scripted,
            gc,
            relax: attempt.relax,
            lld: attempt.lld,
            dead_reloc: &attempt.dead_reloc,
            unused,
            exports,
            imports,
            unimported,
            movable: &movable,
            room: bald_elf_replace_room::read(cache_path, &loaded.generation),
            several: !attempt.shuffled && !attempt.named_order,
            template: template.as_ref(),
            shared: attempt.shared,
            export_stands: if loads { Some(&stands) } else { None },
            kept: if gc { Some(&kept) } else { None },
        };
        // Data that must move is read by objects the relink did not change:
        // with those laid out again too, the patch is made.
        let names = match bald_elf_replace::patch(&parsed, state.clone(), &changed, &options, loaded.generation) {
            Ok(patched) => break (patched, bounds_unused),
            Err(Refused::Reason(reason))
                if reason == "changed GNU properties need a full link" && !parsed.properties_verified =>
            {
                bald_elf_replace_properties::verify(
                    &mut parsed,
                    &changed,
                    &bald_elf_replace_properties::population::Population {
                        loaded,
                        changes: &attempt.changes,
                        state: state.as_ref(),
                        context,
                    },
                    &attempt.property_options,
                    attempt.lld,
                )?;
                continue;
            }
            Err(Refused::Reason(reason)) => return Err(reason),
            Err(Refused::Retry) => continue,
            Err(Refused::Moves(_)) if round == 3 => return Err("moved data keeps reaching more objects".into()),
            // The entry and the initializers are where the image's headers
            // say, and a `--defsym` alias where the link put it.
            Err(Refused::Moves(names)) if names.iter().any(|name| attempt.required.contains(name)) => {
                return Err("a name the link itself refers to would move".into());
            }
            Err(Refused::Moves(names)) => names,
            // The template is laid out afresh, with every object that has
            // or reads thread-local data; in the link's order, which one
            // that sorts or shuffles its sections does not keep.
            Err(Refused::Template) if template.is_some() || attempt.named_order || attempt.shuffled => {
                return Err("a changed object's thread-local data changes each thread's block".into());
            }
            Err(Refused::Template) => {
                let places =
                    complete::template::objects(loaded, &parsed, state.as_ref(), &mut changed, &shelf, &tables)?;
                template = Some(places);
                continue;
            }
        };
        round += 1;
        movable.extend(names);
        complete::moves::dependents(loaded, &parsed, state.as_ref(), &mut changed, &shelf, &tables, &movable)?;
    };
    shelf.others.none_wanted(&patched.unexported)?;
    bald_elf_replace_needed::unchanged(&parsed, &shelf, &changed)?;
    if !attempt.lld {
        let ctf_inputs: Vec<_> = changed.iter().map(|input| (input.key.as_str(), input.object.elf.data)).collect();
        bald_elf_ctf::relink::replace(context, &parsed.elf, &ctf_inputs, &mut patched)
            .map_err(|error| error.to_string())?;
    }
    timer.phase("replace-plan");
    drop(changed);
    drop(parsed);
    // The image predicate and planning references are no longer borrowed.
    let mut hidden_call_targets = hidden_call_proof.into_inner().transpose()?.unwrap_or_default();
    let old_id =
        patched.build_id.and_then(|(at, len)| Some((image.len(), image.get(at as usize..at as usize + len)?.to_vec())));
    drop(map);
    if patched.gnu_calls_changed {
        bald_elf_replace_state::calls::invalidate(cache_path)?;
    }
    bald_output_io::stage_for_patch(output, &file, transaction, bald_output_io::OutputMode::Executable)
        .map_err(|error| error.to_string())?;
    let mut dirty = Vec::with_capacity(patched.writes.bytes.len());
    let mut state = std::mem::take(&mut patched.state);
    state.bounds_unused = bounds_unused;
    // What each placed object's sections refer to, for the next patch.
    for (key, names, owner) in settled.into_inner().2 {
        let placed = state.objects.iter_mut().filter(|object| object.key == key);
        placed.for_each(|object| (object.used, object.owner) = (names.clone(), owner));
    }
    state.remember(verified);
    let mut write = || -> std::io::Result<()> {
        file.set_len(patched.length)?;
        let mut buffer = Vec::new();
        for &(from, to, length) in &patched.writes.copies {
            buffer.resize(4 << 20, 0);
            let mut done = 0;
            while done < length {
                let chunk = &mut buffer[..(length - done).min(4 << 20) as usize];
                bald_input_cache_io::read_exact_at(&file, chunk, from + done)?;
                bald_input_cache_io::write_all_at(&file, chunk, to + done)?;
                done += chunk.len() as u64;
            }
            dirty.push(to as usize..(to + length) as usize);
        }
        // SAFETY: the staged output this process alone writes.
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file) }?;
        patched.writes.store_in(&mut map)?;
        dirty.extend(patched.writes.bytes.iter().map(|(at, bytes)| *at as usize..*at as usize + bytes.len()));
        if let Some((at, len)) = patched.build_id.filter(|_| loaded.bid_kind != 2) {
            let field = at as usize..at as usize + len;
            map[field.clone()].fill(0);
            let digest = match old_id.as_ref().filter(|_| bald_build_id_ledger::covers(len)) {
                Some((size, id)) => bald_build_id_ledger::patched(cache_path, &map, (*size, id), field.clone(), &dirty),
                None => bald_output_patch::build_id_bytes(&map, len),
            };
            map[field.clone()].copy_from_slice(&digest);
            dirty.push(field);
        }
        Ok(())
    };
    let (written, stated) = std::thread::scope(|scope| {
        let stating = scope.spawn(|| state.stage(cache_path));
        (write(), stating.join().unwrap_or(false))
    });
    if written.is_err() || transaction.publish().is_err() {
        let _ = (transaction.discard(output), State::staged(cache_path, false));
        return Err("the patched output could not be written".into());
    }
    timer.phase("replace-write");
    commit(cache, &attempt.changes, &dirty);
    if attempt.stats {
        let of = |area: bald_elf_replace_state::Area| format!("{} of {}", area.used, area.capacity);
        let (code, constants, data, relocated) = (of(state.code), of(state.rodata), of(state.data), of(state.relro));
        eprintln!("bald: patch segments: code {code}, read-only {constants}, data {data}, relocated {relocated} bytes");
    }
    if State::staged(cache_path, stated) && patched.gnu_calls_changed {
        hidden_call_targets.apply(&patched.gnu_call_deltas);
        hidden_call_targets.save(cache_path, loaded.generation);
    }
    bald_input_cache_state::set_recent_fast_relink_best_effort(cache, true);
    timer.phase("replace-link");
    Ok(())
}

/// The global names `object` marks address-significant: those its
/// `.llvm_addrsig` lists, or every one it names if it has no such table.
fn significant<'a>(object: &'a Object<'_>) -> Box<dyn Iterator<Item = &'a [u8]> + 'a> {
    let global = move |index: usize| {
        let named = object.symbols.get(index).filter(|symbol| symbol.binding() != bald_elf_types::STB_LOCAL);
        named.map(|_| object.symbol_name(index))
    };
    let table =
        (0..object.elf.sections.len()).find(|&i| object.elf.sections[i].kind == bald_elf_types::SHT_LLVM_ADDRSIG);
    let Some(mut bytes) = table.and_then(|table| object.elf.bytes(table)) else {
        return Box::new((0..object.symbols.len()).filter_map(global));
    };
    let mut indices = Vec::new();
    while !bytes.is_empty() {
        let (mut value, mut shift) = (0usize, 0);
        while let [byte, rest @ ..] = bytes {
            bytes = rest;
            value |= usize::from(byte & 0x7f) << shift.min(56);
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        indices.push(value);
    }
    Box::new(indices.into_iter().filter_map(global))
}

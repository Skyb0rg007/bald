mod retained;

use anyhow::Result;
use bald_elf_driver_inputs::{catalog_undefined_globs, expand_undefined_globs};
use bald_elf_driver_state::PreparedLink;
use bald_elf_reports::{
    ExtractionReports, loaded_unit_name, raw_unit_name, warn_backward_references, write_extraction_reports,
};
use bald_input_cache_state::CacheRecorder;
use bald_input_materialize::{self as materialize, MaterializedInputs, PreParsed};
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, LoadedFile, ObjectFile, RawInput};
use bald_link_lto::ExcludedLtoSymbols;
use bald_link_lto_plugin::Plugins;
use bald_output_io::OutputTransaction;
use bald_output_prepopulate::LayoutPrepopulate;
use bald_resolve_extract as resolve;
use bald_resolve_extract_types::input_ref::{InputRef, input_refs};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, WhyExtract};
use bald_timing::Timer;
use rayon::iter::{IndexedParallelIterator, IntoParallelRefIterator, IntoParallelRefMutIterator, ParallelIterator};

#[derive(Clone, Copy)]
pub struct PipelineOptions {
    pub merge: bool,
    pub debug: bald_layout_bin_names::DebugOutput,
    pub gc: bool,
    /// Conservative post-selection proof for GNU native backward references.
    pub gc_backrefs: bool,
}

#[derive(Clone, Copy)]
pub struct Roots<'a> {
    pub excluded_libraries: &'a [String],
    pub expressions: Option<&'a bald_resolve_extract_types::expressions::Plan>,
    pub undefined: &'a [bald_script_name::Name],
    pub definitions: &'a [(Vec<u8>, usize, bool)],
    pub undefined_glob: &'a [String],
    /// Names that extract members like `-u` but are not `-u` symbols: the
    /// entry and what `--defsym` and script expressions read.
    pub extract_only: &'a [bald_script_name::Name],
    pub wrap: &'a [String],
    pub lto: bald_resolve_extract_types::LtoObjects<'a>,
    /// The ld.lld driver, which picks providers as lld does.
    pub ld_lld: bool,
    pub cross_ref_frontiers: bool,
    /// No archive member upgrades a common symbol.
    pub keep_commons: bool,
    /// GNU references allowed to remain undefined do not extract backward.
    pub skip_backward: bool,
    /// Only a shared library's references do not extract backward.
    pub skip_backward_from_dsos: bool,
}

#[derive(Clone, Copy)]
pub struct PreparationOptions<'a> {
    pub reads: Option<&'a bald_lto_extraction_history::reads::ReadOrder<'a>>,
    pub history: Option<&'a bald_lto_extraction_history::History<'a>>,
    pub trace_symbols: &'a [String],
    pub trace_inputs: Option<(usize, usize)>,
    pub pipelines: PipelineOptions,
    pub roots: Roots<'a>,
    pub reports: ExtractionReports<'a>,
}

trait ArchivePopulation<'link>: Sized + Sync {
    type Unit: Sync + ExtractionInput<'link>;
    fn refs(&self) -> Vec<InputRef<'_, 'link>>;

    fn units(&self) -> &[Self::Unit];
    fn lazy_bytes(unit: &Self::Unit) -> usize;
    fn lazy_symbols(unit: &Self::Unit) -> Option<&'link [LazySym<'link>]>;
    fn eager_object(unit: &Self::Unit) -> Option<&'link ObjectFile<'link>>;
    fn unit_name(unit: &Self::Unit) -> bald_input_origin::Source<'_>;

    fn select_live(
        &self,
        storage: &'link LinkStorage,
        roots: bald_resolve_extract_types::Roots<'_>,
        pre: Option<&PreParsed<'link>>,
        on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
        why: Option<&mut Vec<WhyExtract<'link>>>,
        globs: Option<(&[String], usize)>,
    ) -> Result<bald_resolve_extract_types::Selection>;

    fn materialize(
        self,
        storage: &'link LinkStorage,
        live: &[bool],
        pre: Option<&PreParsed<'link>>,
    ) -> Result<MaterializedInputs<'link>>;
}

struct RawArchivePopulation<'link>(Vec<RawInput<'link>>);

impl<'link> ArchivePopulation<'link> for RawArchivePopulation<'link> {
    type Unit = RawInput<'link>;

    fn units(&self) -> &[Self::Unit] {
        &self.0
    }

    fn refs(&self) -> Vec<InputRef<'_, 'link>> {
        input_refs(&self.0)
    }

    fn select_live(
        &self,
        storage: &'link LinkStorage,
        roots: bald_resolve_extract_types::Roots<'_>,
        pre: Option<&PreParsed<'link>>,
        on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
        why: Option<&mut Vec<WhyExtract<'link>>>,
        globs: Option<(&[String], usize)>,
    ) -> Result<bald_resolve_extract_types::Selection> {
        // The engine's RawInput copy lives in its own crate.
        resolve::select_live_raw_pipelined(storage, &self.0, roots, pre, on_parsed, why, globs)
    }

    fn lazy_bytes(unit: &Self::Unit) -> usize {
        match unit {
            RawInput::Member(member) => member.data.len(),
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Dso(_) => 0,
        }
    }

    fn lazy_symbols(unit: &Self::Unit) -> Option<&'link [LazySym<'link>]> {
        match unit {
            RawInput::Member(member) => Some(member.syms),
            RawInput::Lto(unit) => unit.syms,
            RawInput::Object(_) | RawInput::Dso(_) => None,
        }
    }

    fn eager_object(unit: &Self::Unit) -> Option<&'link ObjectFile<'link>> {
        match unit {
            RawInput::Object(object) => Some(object),
            RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
        }
    }

    fn unit_name(unit: &Self::Unit) -> bald_input_origin::Source<'_> {
        raw_unit_name(unit)
    }

    fn materialize(
        self,
        storage: &'link LinkStorage,
        live: &[bool],
        pre: Option<&PreParsed<'link>>,
    ) -> Result<MaterializedInputs<'link>> {
        materialize::materialize_selected_raw(storage, self.0, live, pre)
    }
}

struct LoadedArchivePopulation<'link>(Vec<LoadedFile<'link>>);

impl<'link> ArchivePopulation<'link> for LoadedArchivePopulation<'link> {
    type Unit = LoadedFile<'link>;

    fn units(&self) -> &[Self::Unit] {
        &self.0
    }

    fn refs(&self) -> Vec<InputRef<'_, 'link>> {
        input_refs(&self.0)
    }

    fn select_live(
        &self,
        storage: &'link LinkStorage,
        roots: bald_resolve_extract_types::Roots<'_>,
        pre: Option<&PreParsed<'link>>,
        on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
        why: Option<&mut Vec<WhyExtract<'link>>>,
        globs: Option<(&[String], usize)>,
    ) -> Result<bald_resolve_extract_types::Selection> {
        // This crate holds the engine's one LoadedFile copy.
        resolve::select_live_pipelined_globs(storage, &self.0, roots, pre, on_parsed, why, globs)
    }

    fn lazy_bytes(unit: &Self::Unit) -> usize {
        match unit {
            LoadedFile::Lazy(member) => member.data.len(),
            LoadedFile::Eager(_) | LoadedFile::Dso(_) => 0,
        }
    }

    fn lazy_symbols(unit: &Self::Unit) -> Option<&'link [LazySym<'link>]> {
        match unit {
            LoadedFile::Lazy(member) => Some(member.syms),
            LoadedFile::Eager(_) | LoadedFile::Dso(_) => None,
        }
    }

    fn eager_object(unit: &Self::Unit) -> Option<&'link ObjectFile<'link>> {
        match unit {
            LoadedFile::Eager(object) => Some(object),
            LoadedFile::Lazy(_) | LoadedFile::Dso(_) => None,
        }
    }

    fn unit_name(unit: &Self::Unit) -> bald_input_origin::Source<'_> {
        loaded_unit_name(unit)
    }

    fn materialize(
        self,
        storage: &'link LinkStorage,
        live: &[bool],
        pre: Option<&PreParsed<'link>>,
    ) -> Result<MaterializedInputs<'link>> {
        materialize::materialize_pre_indexed(storage, self.0, live, pre)
    }
}

fn parse_pipelines<'link>(
    units: usize,
    lazy_bytes: usize,
    options: PipelineOptions,
) -> (
    Option<PreParsed<'link>>,
    Option<bald_layout_bin_merge_scan::MergePipeline<'link>>,
    Option<bald_gc_pre::GcPipeline<'link>>,
) {
    let pre = (lazy_bytes >= (8 << 20)).then(|| PreParsed::new(units));
    let merge = (pre.is_some() && options.merge)
        .then(|| bald_layout_bin_merge_scan::MergePipeline::new(units, options.debug, lazy_bytes as u64));
    let gc =
        (pre.is_some() && options.gc && rayon::current_num_threads() >= 8).then(|| bald_gc_pre::GcPipeline::new(units));
    (pre, merge, gc)
}

// The generic and its two wrappers are forced into the driver so the crate
// boundary adds no calls and keeps the caller's PGO context.
#[expect(
    clippy::too_many_arguments,
    reason = "archive preparation keeps independent phase inputs and outputs explicit"
)]
#[inline(always)]
fn prepare_population<'link, P: ArchivePopulation<'link>>(
    storage: &'link LinkStorage,
    cache: CacheRecorder<'link>,
    output_transaction: &OutputTransaction,
    options: PreparationOptions<'_>,
    timer: &mut Timer,
    population: P,
    lto: Option<Plugins<'link>>,
    excluded_lto_symbols: ExcludedLtoSymbols,
    layout_prepopulate: Option<LayoutPrepopulate>,
) -> Result<PreparedLink<'link>> {
    let lazy_bytes = population.units().iter().map(P::lazy_bytes).sum();
    let (mut pre, merge_pipeline, gc_pipeline) =
        parse_pipelines(population.units().len(), lazy_bytes, options.pipelines);
    let analyze = |idx: usize, object: &'link ObjectFile<'link>| {
        if let Some(pipeline) = merge_pipeline.as_ref() {
            pipeline.fill(storage, cache.read(), idx, object);
        }
        if let Some(pipeline) = gc_pipeline.as_ref() {
            pipeline.fill(storage, cache, idx, object);
        }
    };
    let expression_key = options.roots.expressions.map(|plan| {
        use std::hash::{Hash, Hasher};
        let mut hash = rustc_hash::FxHasher::default();
        plan.hash(&mut hash);
        hash.finish()
    });
    let mut policy = format!(
        "{:?}|{:?}|{}|{}|{}|{}|{:?}|{:?}",
        options.roots.undefined,
        options.roots.wrap,
        options.roots.ld_lld,
        options.roots.keep_commons,
        options.roots.lto.start,
        options.roots.lto.count,
        options.roots.lto.references,
        expression_key
    );
    if options.pipelines.gc_backrefs {
        policy.push_str("|gc-backrefs");
    }
    if options.roots.cross_ref_frontiers {
        policy.push_str("|cross-ref-frontiers");
    }
    if options.roots.ld_lld && !options.roots.undefined_glob.is_empty() {
        policy.push_str(&format!("|glob-read-phases:{:?}", options.roots.undefined_glob));
    }
    // Only a link that reports extraction causes pays for them: ranking them
    // is serial work (a fifth of a Rust debug link's extraction), and a
    // retained closure is keyed by whether its link wanted them.
    let want_why = options.reports.why_extract.is_some()
        || (options.reports.map && !options.reports.lld)
        || options.reports.backrefs.is_some();
    if want_why {
        policy.push_str("|causes");
    }
    let closure = bald_elf_archive_reuse::Plan::open(cache.read(), population.units(), policy.as_bytes());
    let retained = closure.as_ref().and_then(|plan| plan.load(storage, population.units().len()));
    let mut why_records = Vec::new();
    let mut replayed = false;
    let mut why = want_why.then_some(&mut why_records);
    let root_options = bald_resolve_extract_types::Roots {
        record_load_order: options.roots.cross_ref_frontiers,
        expressions: options.roots.expressions,
        undefined: &[],
        definitions: options.roots.definitions,
        forced: options.roots.undefined,
        wrap: options.roots.wrap,
        excluded_libraries: options.roots.excluded_libraries,
        lto: options.roots.lto,
        ld_lld: options.roots.ld_lld,
        keep_commons: options.roots.keep_commons,
        skip_backward: options.roots.skip_backward,
        skip_backward_from_dsos: options.roots.skip_backward_from_dsos,
    };
    let undefined = if options.roots.ld_lld && !options.roots.undefined_glob.is_empty() {
        catalog_undefined_globs(true, options.roots.undefined, options.roots.undefined_glob, population.units())
    } else {
        expand_undefined_globs(
            options.roots.ld_lld,
            options.roots.undefined,
            options.roots.undefined_glob,
            population.units(),
        )
    };
    let mut roots: Vec<_> = options.roots.undefined.iter().chain(options.roots.extract_only).cloned().collect();
    let start = roots.len();
    let globs = (options.roots.ld_lld && undefined.len() > options.roots.undefined.len())
        .then_some((options.roots.undefined_glob, start));
    if options.roots.ld_lld {
        roots.extend_from_slice(&undefined[options.roots.undefined.len()..]);
    } else {
        roots = undefined.iter().chain(options.roots.extract_only).cloned().collect();
    }
    // `take` makes the selector closure own a mutable slot rather than the
    // borrow itself, so it can run beside the eager-object GC scan.
    let mut select = || -> Result<bald_resolve_extract_types::Selection> {
        let roots = bald_resolve_extract_types::Roots { undefined: &roots, ..root_options };
        let on_parsed = (merge_pipeline.is_some() || gc_pipeline.is_some())
            .then_some(&analyze as &(dyn Fn(usize, &'link ObjectFile<'link>) + Sync));
        // Plain lld links: one map of archive definitions decides.
        let simple = why.is_none() && globs.is_none();
        let units = population.units();
        if let Some(selection) =
            bald_resolve_extract_onepass::select(storage, units, &roots, (pre.as_ref(), on_parsed), simple)
        {
            return Ok(selection);
        }
        let selection = population.select_live(storage, roots, pre.as_ref(), on_parsed, why.take(), globs)?;
        bald_resolve_extract_onepass::check_plan(&selection.live);
        Ok(selection)
    };
    // Eager objects are already parsed. Their edge scan shares the extraction
    // window, whose serial reachability drain would otherwise leave workers
    // idle. Both population adapters expose only their eager object variant.
    let mut selection = if let Some(retained) = retained {
        replayed = true;
        why_records = retained.why;
        bald_resolve_extract_types::Selection {
            live: retained.live,
            order: retained.order,
            load_order: retained.load_order,
            load_at: retained.load_at,
            script_undefined: retained.script_undefined,
            script_provided: retained.script_provided,
            script_definitions: Vec::new(),
        }
    } else if let Some(pipeline) = gc_pipeline.as_ref() {
        rayon::join(select, || {
            population.units().par_iter().enumerate().for_each(|(idx, unit)| {
                if let Some(object) = P::eager_object(unit) {
                    pipeline.fill(storage, cache, idx, object);
                }
            })
        })
        .0?
    } else {
        select()?
    };
    // The ordinary forward closure never pays for another graph or scan.
    // Proofs use all potential outside references and temporary native views;
    // the final materializer below always reads the original ELF records.
    if options.pipelines.gc_backrefs && !replayed && bald_elf_gc_backrefs::needed(population.units(), &selection) {
        let parsed = pre.get_or_insert_with(|| PreParsed::new(population.units().len()));
        if let Some(corrected) = bald_elf_gc_backrefs::replay(
            storage,
            cache,
            &population.refs(),
            bald_resolve_extract_types::Roots { undefined: &roots, ..root_options },
            &selection,
            parsed,
            want_why.then_some(&mut why_records),
            globs,
        )? {
            selection = corrected;
        }
    }
    let bald_resolve_extract_types::Selection {
        live,
        order,
        load_order,
        load_at,
        script_undefined,
        script_provided,
        ..
    } = selection;
    if let Some(closure) = closure {
        closure.finish(
            &live,
            &order,
            &load_at,
            (load_order.as_deref(), script_undefined.as_deref(), script_provided.as_deref()),
            &why_records,
            timer.prints_stats(),
        );
    }
    let name_of = |index: bald_input_types::FileId| P::unit_name(&population.units()[index.index()]);
    if let Some(diagnostics) = options.reports.backrefs {
        let order = bald_resolve_scan_order::ScanOrder::new(population.units());
        let weak = |member: bald_input_types::FileId, symbol: &[u8]| {
            P::lazy_symbols(&population.units()[member.index()]).is_some_and(|symbols| {
                symbols.iter().any(|defined| matches!(defined, LazySym::Def(name) if *name == symbol))
            })
        };
        // Built on the first backward record only: the latest lazy unit
        // defining each name.
        let latest = std::cell::OnceCell::new();
        let later = |referrer: bald_input_types::FileId, symbol: &[u8]| {
            let latest = latest.get_or_init(|| {
                let mut latest = rustc_hash::FxHashMap::<&[u8], usize>::default();
                for (index, unit) in population.units().iter().enumerate() {
                    let ExtractionView::Summary { syms, lazy: true, .. } = unit.extraction_view() else {
                        continue;
                    };
                    for defined in syms {
                        if let LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) = *defined {
                            let best = latest.entry(name).or_insert(index);
                            if order.backward(*best, index) {
                                *best = index;
                            }
                        }
                    }
                }
                latest
            });
            (latest.get(symbol)).is_some_and(|&unit| order.backward(referrer.index(), unit))
        };
        warn_backward_references(
            diagnostics,
            &why_records,
            &|member, referrer| order.backward(member.index(), referrer.index()),
            &weak,
            &later,
            &name_of,
        );
    }
    let merged = options.history.map(|history| {
        history.merge(
            (0..population.units().len())
                .map(|index| name_of(bald_input_types::FileId::from_usize_unchecked(index)))
                .collect(),
            &live,
            &why_records,
            options.trace_inputs.map_or(0..0, |(start, count)| start..start + count),
        )
    });
    let report_live = merged.as_ref().map_or(live.as_slice(), |m| m.live.as_slice());
    let report_why = merged.as_ref().map_or(why_records.as_slice(), |m| m.why.as_slice());
    let report_name =
        |index: bald_input_types::FileId| merged.as_ref().map_or_else(|| name_of(index), |m| m.sources[index.index()]);
    let archive_members = (options.reports.map && !options.reports.lld)
        .then(|| bald_elf_reports::render_archive_members(report_why, &report_name));
    let archive_counts = timer.exclude(|| -> Result<Vec<(String, usize, usize)>> {
        write_extraction_reports(
            ExtractionReports {
                entry: options.reports.entry.filter(|entry| {
                    options.reports.why_extract.is_some() && !undefined.iter().any(|name| name == entry)
                }),
                ..options.reports
            },
            output_transaction,
            report_live,
            report_why,
            report_live.len(),
            &report_name,
        )
    })?;
    timer.phase("extract");
    let (start, count) = options.trace_inputs.unwrap_or((0, population.units().len()));
    bald_elf_reports::symbol_trace::command_line(
        options.trace_symbols,
        options.roots.undefined.iter().map(|name| name.as_bytes()),
        options.roots.ld_lld,
    );
    bald_elf_reports::symbol_trace::report(
        &population.units()[start..start + count],
        &live[start..start + count],
        options.trace_symbols,
        &bald_resolve_extract_types::Roots { undefined: &roots, ..root_options },
        None,
    );
    let fresh = !order.is_empty();
    let mut extracted = Vec::new();
    let mut retained = 0;
    if !options.roots.ld_lld && lto.is_some() {
        // Native members became eager before codegen, but their constructors
        // and sections still follow the archive's original extraction walk.
        for (input, unit) in population.units().iter().enumerate() {
            if let Some(object) = P::eager_object(unit) {
                let order = object.origin.load_order();
                if order != 0 {
                    if extracted.is_empty() {
                        extracted.resize(live.len(), 0u32);
                    }
                    extracted[input] = object.origin.extraction_order();
                    retained = retained.max(order);
                }
            }
        }
    }
    anyhow::ensure!(u64::from(retained) + (order.len() as u64) < 0x8000_0000, "too many archive extractions");
    if retained != 0 {
        for (position, &member) in order.iter().enumerate() {
            extracted[member] = retained + position as u32 + 1;
        }
    }
    let retained_reorder = retained != 0 && !extracted.iter().copied().filter(|&order| order != 0).is_sorted();
    let mut loaded_at: Vec<usize> = Vec::new();
    // A monotone forward closure already has population order. Only actual
    // reordering or backward loads need archive identities and placement keys.
    if retained_reorder || options.roots.ld_lld && !order.is_empty() || !load_at.is_empty() || !order.is_sorted() {
        loaded_at.reserve(live.len());
        let mut previous = None;
        for (input, unit) in population.units().iter().enumerate() {
            let archive = match unit.extraction_view() {
                ExtractionView::Summary { name, lazy: true, .. } => {
                    name.get(..unit.archive_name_len() as usize).filter(|name| !name.is_empty())
                }
                ExtractionView::Object(object) if retained != 0 && extracted[input] != 0 => {
                    object.name.get(..object.origin.archive_name_len() as usize).filter(|name| !name.is_empty())
                }
                ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => None,
            };
            let start = match (archive, previous) {
                (Some(name), Some((old, rank, start))) if name == old && rank == unit.rank() => start,
                _ => input,
            };
            loaded_at.push(start);
            previous = archive.map(|name| (name, unit.rank(), start));
        }
    }
    // A replayed closure skipped the extraction that feeds the scan
    // pipelines as it parses: feed them here, or the phases after pay for
    // their scans on fewer threads.
    let lazy: Vec<bool> = if replayed && (merge_pipeline.is_some() || gc_pipeline.is_some()) {
        population.units().iter().map(|unit| P::eager_object(unit).is_none()).collect()
    } else {
        Vec::new()
    };
    let MaterializedInputs { mut files, dsos, mut file_indices, dso_indices } =
        population.materialize(storage, &live, pre.as_ref())?;
    if !lazy.is_empty() {
        files.par_iter().zip(&file_indices).for_each(|(&object, &input)| {
            if lazy[input] {
                analyze(input, object);
            } else if let Some(pipeline) = gc_pipeline.as_ref() {
                pipeline.fill(storage, cache, input, object);
            }
        });
    }
    bald_elf_archive_patch::record_members(storage, cache, &mut files);
    if retained == 0 {
        extracted.resize(live.len(), 0u32);
        for (position, member) in order.into_iter().enumerate() {
            extracted[member] = position as u32 + 1;
        }
    }
    for (member, at) in load_at {
        loaded_at[member] = loaded_at[member].max(at);
    }
    let load_key = |input: usize| (loaded_at[input], extracted[input]);
    if !loaded_at.is_empty() && file_indices.windows(2).any(|pair| load_key(pair[0]) > load_key(pair[1])) {
        let mut indexed: Vec<_> = files.into_iter().zip(file_indices).collect();
        indexed.sort_by_key(|&(_, input)| load_key(input));
        (files, file_indices) = indexed.into_iter().unzip();
    }
    if retained != 0 || fresh && options.reads.is_some() {
        retained::order(&mut files, &mut file_indices, &extracted, options.reads.filter(|_| fresh));
    }
    // Each extracted member gets a copy of its object record carrying its
    // order.
    let reorder = |(position, (object, &input)): (usize, (&mut &'link ObjectFile<'link>, &usize))| {
        if extracted[input] != 0 || load_order.is_some() {
            let extraction_order = if options.roots.ld_lld { position as u32 + 1 } else { extracted[input] };
            // SAFETY: metadata teardown drops owned containers without reading borrowed input.
            *object = unsafe {
                storage.retain_borrowed(bald_input_types::ObjectFile {
                    origin: match &load_order {
                        Some(ranks) => object.origin.with_load_order(ranks[input], extracted[input] != 0),
                        None => object.origin.with_extraction_order(extraction_order),
                    },
                    ..(**object).clone()
                })
            };
        }
    };
    files.par_iter_mut().zip(&file_indices).enumerate().with_min_len(64).for_each(reorder);
    let mut undefined = if options.roots.ld_lld {
        let mut forced = options.roots.undefined.to_vec();
        if !options.roots.undefined_glob.is_empty() {
            // Archive glob demands become regular declarations when read.
            // DSO-only matches have no such declaration: keep their -u
            // demand for final resolution and dynamic-symbol emission.
            forced.extend(
                undefined
                    .into_iter()
                    .skip(options.roots.undefined.len())
                    .filter(|name| dsos.iter().any(|dso| dso.definition(name.as_bytes()).is_some())),
            );
        }
        forced
    } else {
        undefined
    };
    undefined.extend(script_undefined.into_iter().flatten());
    let cross_ref_indices = options
        .roots
        .cross_ref_frontiers
        .then(|| file_indices.iter().map(|&input| loaded_at.get(input).copied().unwrap_or(input).max(input)).collect());
    Ok(PreparedLink {
        lld_member_names: if options.roots.ld_lld {
            files
                .iter()
                .zip(&file_indices)
                .filter(|&(_, &input)| extracted[input] != 0)
                .map(|(&file, &input)| (loaded_at[input], file))
                .collect()
        } else {
            Vec::new()
        },
        lld_symbol_names: Default::default(),
        lto_undefined: Vec::new(),
        lto_ir: None,
        lto_definitions: Vec::new(),
        lazy_definitions: Vec::new(),
        lazy_default_versions: Vec::new(),
        script_provided,
        early_defined: None,
        archive_members,
        unclaimed_ir: None,
        write_workers: None,
        undefined,
        archive_counts,
        excluded_lto_symbols,
        files,
        file_indices,
        dsos,
        dso_indices,
        load_order,
        cross_ref_indices,
        needed: Default::default(),
        merge_pipeline,
        gc_pipeline,
        lto,
        layout_prepopulate,
    })
}

#[expect(clippy::too_many_arguments, reason = "raw archive preparation keeps independent phase inputs explicit")]
#[inline(always)]
pub fn prepare_raw<'link>(
    storage: &'link LinkStorage,
    cache: CacheRecorder<'link>,
    output_transaction: &OutputTransaction,
    options: PreparationOptions<'_>,
    timer: &mut Timer,
    raw: Vec<RawInput<'link>>,
    lto: Option<Plugins<'link>>,
    layout_prepopulate: Option<LayoutPrepopulate>,
) -> Result<PreparedLink<'link>> {
    prepare_population(
        storage,
        cache,
        output_transaction,
        options,
        timer,
        RawArchivePopulation(raw),
        lto,
        Default::default(),
        layout_prepopulate,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "materialized archive preparation keeps independent phase inputs explicit"
)]
#[inline(always)]
pub fn prepare_loaded<'link>(
    storage: &'link LinkStorage,
    cache: CacheRecorder<'link>,
    output_transaction: &OutputTransaction,
    options: PreparationOptions<'_>,
    timer: &mut Timer,
    loaded: Vec<LoadedFile<'link>>,
    lto: Option<Plugins<'link>>,
    excluded_lto_symbols: ExcludedLtoSymbols,
    layout_prepopulate: Option<LayoutPrepopulate>,
) -> Result<PreparedLink<'link>> {
    prepare_population(
        storage,
        cache,
        output_transaction,
        options,
        timer,
        LoadedArchivePopulation(loaded),
        lto,
        excluded_lto_symbols,
        layout_prepopulate,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_input_types::{GsymMeta, MemberUnit};

    #[test]
    fn raw_and_loaded_adapters_expose_the_same_lazy_member() {
        let symbols = [LazySym::Def(b"wanted")];
        let metadata: [GsymMeta; 0] = [];
        let member = MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "libsample.a(member.o)",
            archive_name_len: 11,
            rank: 0,
            read_until: Default::default(),
            data: b"object bytes",
            syms: &symbols,
            meta: &metadata,
        };
        let raw = RawArchivePopulation(vec![RawInput::Member(&member)]);
        let loaded = LoadedArchivePopulation(vec![LoadedFile::Lazy(&member)]);

        let raw_unit = &raw.units()[0];
        let loaded_unit = &loaded.units()[0];
        assert_eq!(RawArchivePopulation::lazy_bytes(raw_unit), LoadedArchivePopulation::lazy_bytes(loaded_unit));
        let raw_symbols = RawArchivePopulation::lazy_symbols(raw_unit).unwrap();
        let loaded_symbols = LoadedArchivePopulation::lazy_symbols(loaded_unit).unwrap();
        assert!(std::ptr::eq(raw_symbols, loaded_symbols));
        assert_eq!(
            RawArchivePopulation::unit_name(raw_unit).display_bytes(),
            LoadedArchivePopulation::unit_name(loaded_unit).display_bytes()
        );
        assert!(RawArchivePopulation::eager_object(raw_unit).is_none());
        assert!(LoadedArchivePopulation::eager_object(loaded_unit).is_none());
    }
}

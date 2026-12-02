#![cfg_attr(windows, allow(dead_code))]
pub mod summaries;
use anyhow::Result;
use bald_error::implementation::{io_context as io_lit, io_context_message as io_msg};
use bald_input_load::InputContext;
use bald_input_origin::archive_member_is_excluded;
use bald_input_storage::LinkStorage;
use bald_input_types::RawInput;
use bald_link_lto_generated::index_order::ordinary_position;
use bald_link_lto_generated::{LibraryOptions, integrate_generated};
use bald_link_lto_plugin::generated::{Metadata, Objects};
use bald_link_lto_plugin::runtime::ArchiveSelection;
use bald_link_lto_plugin::{BackendShape, PluginOptions, PluginSetup, Plugins, finish_plugin, load_plugins};
use bald_lto::GeneratedInputs;
use bald_lto_abi::{LDPK_COMMON, LDPK_DEF, LDPK_WEAKDEF};
use bald_lto_comdat::Selection;
use bald_lto_extraction_history::versions::version_definitions as claimed_versions;
use bald_lto_rescan::{generated::retain_shared, reload::record_shared};
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions, strong_references};
use bald_lto_symbols::references::{dso_references, script_symbols};
use rustc_hash::{FxHashMap, FxHashSet};
use std::ffi::c_int;
pub type ExcludedLtoSymbols = FxHashSet<Vec<u8>>;
#[derive(Clone, Copy)]
pub struct SymbolOptions<'a> {
    pub duplicate_warnings: Option<&'a bald_args_diagnostics::Diagnostics>,
    pub extraction_reports: bool,
    pub backrefs: Option<&'a bald_args_diagnostics::Diagnostics>,
    pub trace_symbols: &'a [String],
    pub entry: &'a [u8],
    pub init_fini: [Option<&'a str>; 2],
    pub undefined: &'a [bald_script_name::Name],
    pub undefined_globs: &'a [String],
    pub wrap: &'a [String],
    pub defsyms: &'a [(String, u64)],
    pub defsym_aliases: &'a [(String, String)],
    pub script: Option<&'a bald_script_sections::Sections>,
    pub exclude_libs: &'a [String],
    pub exports_all: bool,
    pub allow_multiple_definitions: bool,
    pub demangle: bool,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub no_undefined_version: bool,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    pub needed: &'a [bald_dynamic::SharedObject<'a>],
    pub extraction: bald_resolve_extract_types::Roots<'a>,
}
#[derive(Clone, Copy)]
pub struct RunOptions<'a> {
    pub check_targets: fn(&[RawInput<'_>], Option<&[bool]>) -> Result<()>,
    pub plugin: PluginOptions<'a>,
    pub symbols: SymbolOptions<'a>,
    pub libraries: LibraryOptions<'a>,
}
use bald_link_lto_select::{select_archive_ir, wrapping};

struct ClaimedInputs<'link, 'names> {
    reads: Option<Box<bald_lto_extraction_history::reads::ReadOrder<'link>>>,
    kept: Vec<RawInput<'link>>,
    kept_positions: Vec<usize>,
    claimed: Vec<ClaimedFile<'link>>,
    insertion_symbols:
        Vec<(&'link str, &'link [bald_input_types::LazySym<'link>], &'link [bald_input_types::GsymMeta])>,
    claimed_member: bool,
    excluded_symbols: ExcludedLtoSymbols,
    claimed_bytes: usize,
    native: NativeSymbols<'names>,
    comdats: Option<Selection>,
    temporary_directory: Option<tempfile::TempDir>,
}
#[expect(clippy::too_many_arguments, reason = "Claiming borrows independent plugin and input state.")]
fn claim_inputs<'link: 'names, 'names>(
    storage: &'link LinkStorage,
    raw: Vec<RawInput<'link>>,
    selection: Option<&ArchiveSelection>,
    plugins: &mut [PluginSetup<'link>],
    symbol_options: SymbolOptions<'names>,
    lto_count: usize,
    mut reconstructed: Option<Box<summaries::Claims<'link>>>,
    index_options: &[String],
) -> Result<ClaimedInputs<'link, 'names>> {
    let insertion_symbols = reconstructed.as_mut().map(|claims| std::mem::take(&mut claims.1)).unwrap_or_default();
    let mut temporary_directory = None;
    let mut extract = |name: &str, data: &[u8], index: usize| -> Result<String> {
        if bald_input_file_name::path(name).is_file() {
            return Ok(name.to_string());
        }
        if temporary_directory.is_none() {
            temporary_directory = Some(
                tempfile::Builder::new()
                    .prefix("bald-lto-in-")
                    .tempdir()
                    .map_err(|error| io_lit(error, "cannot create LTO temporary directory"))?,
            );
        }
        let path = temporary_directory
            .as_ref()
            .expect("temporary directory was just created")
            .path()
            .join(format!("m{index}.o"));
        std::fs::write(&path, data)
            .map_err(|error| io_msg(error, format!("cannot write LTO temporary {}", path.display())))?;
        Ok(bald_input_file_name::of_path(&path).into_owned())
    };
    let raw_count = raw.len();
    let mut reads = (!symbol_options.extraction.ld_lld)
        .then(|| Box::new(bald_lto_extraction_history::reads::ReadOrder::with_capacity(raw_count)));
    let mut claimed = Vec::with_capacity(lto_count);
    let mut claimed_member = None;
    let mut excluded_symbols = ExcludedLtoSymbols::default();
    let mut claimed_bytes = 0usize;
    let mut kept = Vec::with_capacity(raw_count - lto_count);
    let mut kept_positions = Vec::with_capacity(raw_count - lto_count);
    let mut native = NativeSymbols::default();
    native.lld = symbol_options.extraction.ld_lld;
    native.after_plugin.extend(selection.into_iter().flat_map(|selection| &selection.after_plugin));
    native.references.extend(
        selection
            .iter()
            .flat_map(|selection| &selection.runtime.names)
            .map(|name| storage.retain(name.as_bytes().to_vec()).as_slice()),
    );
    native.references.insert(symbol_options.entry);
    for name in symbol_options.init_fini.into_iter().flatten() {
        native.references.insert(name.as_bytes());
    }
    for undefined in symbol_options.undefined {
        native.references.insert(undefined.as_bytes());
    }
    for wrapped in symbol_options.wrap {
        if !symbol_options.extraction.ld_lld {
            native.references.insert(wrapped.as_bytes());
        }
        for name in [format!("__wrap_{wrapped}"), format!("__real_{wrapped}")] {
            let name = storage.retain(name.into_bytes()).as_slice();
            if !symbol_options.extraction.ld_lld {
                native.references.insert(name);
            }
            if name.starts_with(b"__real_") {
                native.redefined.insert(name);
            }
        }
    }
    for (_, target) in symbol_options.defsym_aliases {
        native.references.insert(target.as_bytes());
    }
    bald_lto_symbols::references::seed_script(
        &mut native,
        (symbol_options.script, symbol_options.extraction.ld_lld),
        (symbol_options.defsyms, symbol_options.defsym_aliases),
        (symbol_options.extraction.expressions, selection.and_then(|s| s.script_provided.as_deref())),
    );
    if symbol_options.extraction.ld_lld {
        for dso in symbol_options.needed {
            record_shared(&mut native, dso);
            native.references.extend(dso_references(dso));
        }
    }
    let mut claim_names: FxHashMap<std::borrow::Cow<'_, str>, usize> = FxHashMap::default();
    let index_options = (symbol_options.extraction.ld_lld && bald_lto_index::skipped::enabled(index_options))
        .then(|| (index_options, bald_lto_index::skipped::empty_object_suffix(index_options)));
    let index_order = selection.and_then(|selection| selection.index_order.as_deref());
    let batch = plugins.len() == 1 && reconstructed.is_none() && plugins[0].plugin.is_isolated();
    let mut prepared = std::collections::VecDeque::new();
    let mut inputs = bald_link_lto_generated::index_order::inputs(raw, index_order);
    while let Some((index, unit)) = inputs.next() {
        if let Some(reads) = &mut reads {
            reads.record(
                storage,
                &unit,
                index,
                selection.is_none_or(|s| s.live[index]),
                index_order.map_or(index, |r| r[index]),
            );
        }
        let place = bald_lto_symbols::order::position(
            index,
            selection.map_or(0, |selection| selection.extracted[index]),
            index_order.filter(|_| symbol_options.extraction.ld_lld),
        );
        match unit {
            RawInput::Lto(unit) => {
                let probed = unit.lazy && selection.is_some_and(|s| !s.live[index]);
                if batch && prepared.is_empty() {
                    let following = inputs.lto_prefix();
                    if !following.is_empty() {
                        let names: Vec<_> = std::iter::once(unit)
                            .chain(following)
                            .map(|unit| {
                                (
                                    bald_link_lto_generated::index_order::next_claim_name(
                                        unit,
                                        &mut claim_names,
                                        symbol_options.extraction.ld_lld,
                                        index_options,
                                    ),
                                    unit.data,
                                )
                            })
                            .collect();
                        let views: Vec<_> = names.iter().map(|(name, data)| (name.as_str(), *data)).collect();
                        let handles = plugins[0].plugin.claim_many(&views)?;
                        prepared.extend(names.into_iter().zip(handles).map(|((name, _), handle)| (name, handle)));
                    }
                }
                let (claim_name, preclaimed) = match prepared.pop_front() {
                    Some((name, handle)) => (name, Some(handle)),
                    None => (
                        bald_link_lto_generated::index_order::next_claim_name(
                            unit,
                            &mut claim_names,
                            symbol_options.extraction.ld_lld,
                            index_options,
                        ),
                        None,
                    ),
                };
                let mut claim = reconstructed.as_mut().and_then(|claims| claims.take(unit, plugins));
                for (owner, setup) in plugins.iter_mut().enumerate() {
                    if claim.is_some() {
                        break;
                    }
                    let name = if setup.gcc { extract(unit.name, unit.data, index)? } else { claim_name.clone() };
                    let handle = match preclaimed {
                        Some(handle) => handle,
                        None => setup.plugin.claim_with_used(&name, unit.data, !probed)?,
                    };
                    if let Some(handle) = handle {
                        if let Some(index) = &mut setup.index {
                            index.inputs.push((handle, name, unit.data));
                        }
                        claim = Some((owner, handle, setup.plugin.take_symbols(handle)));
                        break;
                    }
                }
                if let Some((owner, handle, symbols)) = claim {
                    if unit.has_object_only {
                        let objects = bald_input_parse::object_only::load(
                            storage,
                            unit.name,
                            unit.data,
                            (unit.archive_name_len, unit.rank),
                        )?;
                        for object in objects {
                            kept_positions.push(index);
                            kept.push(RawInput::Object(object));
                        }
                    }
                    let excluded = archive_member_is_excluded(
                        unit.name,
                        unit.archive_name_len,
                        symbol_options.exclude_libs,
                        symbol_options.extraction.ld_lld,
                    );
                    if excluded && !symbol_options.extraction.ld_lld {
                        let defined = [LDPK_DEF, LDPK_WEAKDEF, LDPK_COMMON];
                        for symbol in symbols.iter().filter(|s| defined.contains(&s.kind)) {
                            if !symbol_options
                                .version_script
                                .is_some_and(|script| script.overrides_archive_exclusion(&symbol.name))
                            {
                                excluded_symbols.insert(symbol.name.clone());
                            }
                        }
                    }
                    claimed_bytes = claimed_bytes.saturating_add(unit.data.len());
                    if native.ordinary_claim(handle * plugins.len() + owner, probed, plugins[owner].gcc) {
                        claimed_member.get_or_insert(unit.archive_name_len != 0);
                    }
                    claimed.push(ClaimedFile {
                        handle: handle * plugins.len() + owner,
                        probed,
                        plugin: owner,
                        name: unit.name,
                        position: place,
                        symbols,
                        excluded,
                    });
                } else {
                    kept_positions.push(index);
                    kept.push(bald_link_lto_plugin::fat::selected_native(
                        storage,
                        unit,
                        selection.map_or(0, |s| s.extracted[index]),
                    )?);
                }
            }
            unit @ (RawInput::Member(_) | RawInput::Object(_)) => {
                kept_positions.push(index);
                kept.push(unit);
            }
            RawInput::Dso(dso) => {
                if symbol_options.extraction.ld_lld || !dso.as_needed {
                    record_shared(&mut native, &dso);
                    native.references.extend(dso_references(&dso));
                } else {
                    for name in dso_references(&dso) {
                        let at = native.shared_references.entry(name).or_insert(index);
                        *at = (*at).max(index);
                    }
                }
                kept_positions.push(index);
                kept.push(RawInput::Dso(dso));
            }
        }
    }
    let plugin_count = plugins.len();
    bald_lto_symbols::initial_bindings::prepare_commons(&claimed, &mut native);
    let comdats = bald_lto_symbols::groups::select(
        storage,
        &kept,
        (
            &kept_positions,
            selection.map(|s| s.live.as_slice()),
            selection.map(|s| s.extracted.as_slice()),
            index_order.filter(|_| symbol_options.extraction.ld_lld),
        ),
        index_order.filter(|_| !symbol_options.extraction.ld_lld),
        &claimed,
        |file| plugins[file.plugin].plugin.comdat_keys(file.handle / plugin_count),
        &mut native,
    )?;
    if symbol_options.extraction.ld_lld {
        for name in symbol_options.wrap {
            // Wrapping redirects real references; listing a name alone does
            // not make an otherwise unused bitcode wrapper externally used.
            let wrapper = storage.retain(format!("__wrap_{name}").into_bytes()).as_slice();
            let real = storage.retain(format!("__real_{name}").into_bytes()).as_slice();
            if native.references.contains(name.as_bytes())
                || claimed.iter().any(|file| {
                    file.symbols
                        .iter()
                        .any(|symbol| symbol.kind == bald_lto_abi::LDPK_UNDEF && symbol.name == name.as_bytes())
                })
            {
                native.references.insert(wrapper);
            }
            if native.references.contains(real) || native.references.contains(wrapper) {
                native.references.insert(name.as_bytes());
            }
        }
    }
    if index_order.is_some() && !symbol_options.extraction.ld_lld {
        let mut physical: Vec<_> = kept.into_iter().zip(kept_positions).collect();
        physical.sort_by_key(|&(_, position)| position);
        (kept, kept_positions) = physical.into_iter().unzip();
    }
    Ok(ClaimedInputs {
        reads,
        kept,
        kept_positions,
        claimed,
        insertion_symbols,
        claimed_member: claimed_member.unwrap_or(false),
        excluded_symbols,
        claimed_bytes,
        native,
        comdats,
        temporary_directory,
    })
}
pub struct RunOutput<'link> {
    pub history: Option<Box<bald_lto_extraction_history::History<'link>>>,
    pub raw_inputs: Vec<RawInput<'link>>,
    pub plugin: Option<Plugins<'link>>,
    pub excluded_symbols: ExcludedLtoSymbols,
    pub lto_objects: Objects<'link>,
    pub trace: bald_elf_reports::symbol_trace::Deferred,
}
impl<'link> RunOutput<'link> {
    fn unchanged(
        raw_inputs: Vec<RawInput<'link>>,
        trace: bald_elf_reports::symbol_trace::Deferred,
        history: Option<Box<bald_lto_extraction_history::History<'link>>>,
        version_definitions: Vec<&'link [u8]>,
    ) -> Self {
        Self {
            history,
            raw_inputs,
            trace,
            plugin: None,
            excluded_symbols: ExcludedLtoSymbols::default(),
            lto_objects: Objects::uncompiled(version_definitions),
        }
    }
}
pub fn run<'link: 'options, 'options>(
    input_context: &InputContext<'link>,
    raw: Vec<RawInput<'link>>,
    options: RunOptions<'options>,
) -> Result<RunOutput<'link>> {
    let storage = input_context.storage();
    let mut raw = raw;
    let mut plugins = Vec::new();
    let mut plugin_wrap = options.symbols.wrap.to_vec();
    if options.symbols.extraction.ld_lld {
        plugin_wrap.extend(options.symbols.defsyms.iter().map(|(name, _)| name.clone()));
        plugin_wrap.extend(options.symbols.defsym_aliases.iter().map(|(name, _)| name.clone()));
        if let Some(script) = options.symbols.script {
            let overrides = script.effective_assignments().filter(|a| !a.provide);
            plugin_wrap.extend(overrides.map(|a| String::from_utf8_lossy(a.name.as_bytes()).into_owned()));
        }
        for unit in &raw {
            if let RawInput::Object(object) = unit {
                plugin_wrap.extend(
                    object.symbols[object.first_global..]
                        .iter()
                        .filter(|symbol| symbol.is_abs())
                        .map(|symbol| String::from_utf8_lossy(object.sym_name(symbol)).into_owned()),
                );
            }
        }
        plugin_wrap.sort_unstable();
        plugin_wrap.dedup();
    }
    let (opaque, mixed) = bald_lto_symbols::opaque_inputs(&raw);
    if mixed
        && !opaque
        && !options.symbols.extraction.ld_lld
        && options.plugin.previous.is_empty()
        && !bald_link_lto_plugin::requested(input_context, &raw, options.plugin)
    {
        return Ok(RunOutput::unchanged(raw, Default::default(), None, Vec::new()));
    }
    let reconstructed = if opaque {
        plugins = load_plugins(input_context, &raw, options.plugin, &plugin_wrap)?;
        Some(summaries::claim(
            storage,
            &mut raw,
            &mut plugins,
            input_context.verbose(),
            options.symbols.extraction.ld_lld,
            options.plugin.arguments,
        )?)
    } else {
        None
    };
    let expanded = ((opaque || options.plugin.lld) && !options.symbols.undefined_globs.is_empty()).then(|| {
        bald_resolve_extract_globs::catalog_inputs(
            options.symbols.extraction.ld_lld,
            options.symbols.undefined,
            options.symbols.undefined_globs,
            &raw,
        )
    });
    let glob_start = options.symbols.extraction.undefined.len();
    let undefined = expanded.as_deref().unwrap_or(options.symbols.undefined);
    let options = RunOptions {
        symbols: SymbolOptions {
            undefined,
            extraction: bald_resolve_extract_types::Roots {
                undefined: expanded.as_deref().unwrap_or(options.symbols.extraction.undefined),
                ..options.symbols.extraction
            },
            ..options.symbols
        },
        ..options
    };
    let mut version_definitions = bald_link_lto_generated::lazy_version_definitions(
        &raw,
        options.symbols.extraction.ld_lld && options.symbols.version_script.is_some(),
    );
    let (mut trace, mut history) = (bald_elf_reports::symbol_trace::Deferred::default(), None);
    let (mut raw, mut selection, pending_fat) = select_archive_ir(
        input_context,
        raw,
        options.symbols.extraction,
        (options.plugin.lld && expanded.is_some()).then_some((options.symbols.undefined_globs, glob_start)),
        options.plugin.arguments,
        options.plugin.path,
        (options.symbols.trace_symbols, opaque.then_some(&mut trace)),
        (options.symbols.extraction_reports, options.symbols.backrefs, &mut history),
    )?;
    let report_names =
        options.plugin.lld.then(|| bald_link_lto_generated::ReportNames::capture(&raw, options.plugin.lld));
    let archive_live = selection.as_ref().map(|selection| selection.live.as_slice());
    (options.check_targets)(&raw, archive_live)?;
    let lto_count = raw.iter().filter(|u| matches!(u, RawInput::Lto(_))).count();
    if lto_count == 0 {
        for setup in &mut plugins {
            setup.plugin.cleanup()?;
        }
        bald_link_lto_plugin::finish_empty_assembly(options.plugin.arguments)?;
        bald_link_lto_generated::pending_fat::without_codegen(
            storage,
            &mut raw,
            pending_fat,
            options.symbols.extraction,
            !options.plugin.kind.is_relocatable(),
        )?;
        return Ok(RunOutput::unchanged(raw, trace, history, version_definitions));
    }
    if reconstructed.is_none() {
        if options.plugin.lld && !options.symbols.wrap.is_empty() {
            plugin_wrap = bald_link_lto_select::wrapping::optimizer_names(&raw, &plugin_wrap, options.symbols.wrap);
        }
        plugins = load_plugins(input_context, &raw, options.plugin, &plugin_wrap)?;
    }
    if plugins.is_empty() {
        bald_link_lto_plugin::finish_empty_assembly(options.plugin.arguments)?;
        bald_link_lto_generated::pending_fat::without_codegen(
            storage,
            &mut raw,
            pending_fat,
            options.symbols.extraction,
            !options.plugin.kind.is_relocatable(),
        )?;
        return Ok(RunOutput::unchanged(raw, trace, history, version_definitions));
    }
    let deferred_bindings = if !options.symbols.extraction.ld_lld {
        bald_link_lto_plugin::runtime::retain_shared(storage, &mut raw, selection.as_mut(), options.symbols.extraction)
    } else {
        Vec::new()
    };
    if let Some(selection) = &selection {
        bald_lto_symbols::order::retain_members(
            storage,
            &mut raw,
            &selection.live,
            &selection.extracted,
            selection.index_order.as_deref().filter(|_| !options.symbols.extraction.ld_lld),
        )?;
    }
    let ClaimedInputs {
        mut reads,
        mut kept,
        kept_positions,
        claimed,
        insertion_symbols,
        claimed_member,
        mut excluded_symbols,
        claimed_bytes,
        mut native,
        comdats,
        temporary_directory,
    } = claim_inputs(
        storage,
        raw,
        selection.as_ref(),
        &mut plugins,
        options.symbols,
        lto_count,
        reconstructed,
        options.plugin.arguments,
    )?;
    if let Some(reads) = &mut reads {
        for pending in pending_fat.iter().rev() {
            reads.insert_unclaimed(pending.unit, pending.position);
        }
    }
    if claimed.is_empty() {
        for setup in &mut plugins {
            setup.plugin.cleanup()?;
        }
        bald_link_lto_plugin::finish_empty_assembly(options.plugin.arguments)?;
        bald_link_lto_generated::pending_fat::without_codegen(
            storage,
            &mut kept,
            pending_fat,
            options.symbols.extraction,
            !options.plugin.kind.is_relocatable(),
        )?;
        return Ok(RunOutput::unchanged(kept, trace, history, version_definitions));
    }
    if plugins.len() > 1 {
        bald_lto_symbols::initial_bindings::cross_plugin(storage, &claimed, &mut native);
    }
    let (lto_references, mut lto_undefined, mut ir) = strong_references(&claimed, options.symbols.extraction.ld_lld);
    if let Some(ir) = ir.as_mut().filter(|_| !options.symbols.wrap.is_empty()) {
        ir.strong_wrapped_definitions =
            wrapping::strong_definitions(claimed.iter().flat_map(|file| &file.symbols), options.symbols.wrap);
    }
    if !options.symbols.extraction.ld_lld {
        bald_lto_rescan::reload::reopen_commons(&mut kept, &kept_positions, &claimed, &mut native);
        bald_lto_symbols::initial_bindings::preserve_with_native_history(
            &mut kept,
            &lto_references,
            Some((&kept_positions, selection.as_ref().and_then(|s| s.index_order.as_deref()), &claimed)),
            &deferred_bindings,
            &native,
        );
        let reads = bald_lto_symbols::references::provided_reads(
            options.symbols.extraction.expressions,
            selection.as_ref().and_then(|s| s.script_provided.as_deref()),
        );
        ir = native.settled_ir_references(
            claimed.iter().flat_map(|file| &file.symbols).map(|s| s.name.as_slice()).chain(reads),
        );
    }
    if let Some(selection) = &selection
        && !selection.script_definitions.is_empty()
    {
        ir.get_or_insert_with(Default::default)
            .definitions
            .extend(selection.script_definitions.iter().cloned().map(|name| (name, 0)));
    }
    if !options.symbols.extraction.ld_lld {
        if !lto_references.is_empty() {
            bald_link_lto_generated::deferred::references(
                &kept,
                (&kept_positions, selection.as_ref().and_then(|s| s.index_order.as_deref()), &claimed),
                &lto_undefined,
                &mut native,
            );
        }
        bald_lto_symbols::initial_bindings::preserve_definitions_at(
            &kept,
            &kept_positions,
            selection.as_ref().and_then(|s| s.index_order.as_deref()),
            &claimed,
            &mut native,
        );
        bald_lto_rescan::reload::preserve_with_plan(
            &mut kept,
            &kept_positions,
            &claimed,
            &lto_references,
            options.symbols.undefined.iter().map(|name| name.as_bytes()),
            options.symbols.extraction.expressions,
            &mut native,
            &mut ir,
        );
        if !native.common_bindings.is_empty() {
            ir.get_or_insert_with(Default::default).common_bindings = std::mem::take(&mut native.common_bindings);
        }
    }
    let overrides_exclusion = |name: &[u8], common| {
        options.symbols.version_script.is_some_and(|script| script.overrides_archive_exclusion(name))
            && (options.symbols.exports_all
                || options.symbols.dynamic_list.is_some_and(|list| list.matches(name, common)))
    };
    let common_exclusions = if options.symbols.extraction.ld_lld {
        bald_lld_common_owners::exclusions(
            &kept,
            &kept_positions,
            selection.as_ref().and_then(|s| s.index_order.as_deref()),
            &claimed,
            options.symbols.exclude_libs,
            |name| overrides_exclusion(name, true),
        )
    } else {
        Vec::new()
    };
    if !common_exclusions.is_empty() {
        native.common_exclusions = Some(Box::new(common_exclusions.iter().cloned().collect()));
    }
    let mut resolutions = build_resolutions(
        &claimed,
        &native,
        ResolutionOptions {
            exports_all: options.symbols.exports_all,
            preserve_all: options.plugin.kind.is_relocatable(),
            allow_multiple_definitions: options.symbols.allow_multiple_definitions,
            duplicate_warnings: options.symbols.duplicate_warnings,
            lld: options.symbols.extraction.ld_lld,
            comdats: comdats.as_ref(),
            demangle: options.symbols.demangle,
            version_script: options.symbols.version_script,
            dynamic_list: options.symbols.dynamic_list,
        },
    )?;
    if !resolutions.plugin_definitions.is_empty() {
        ir.get_or_insert_with(Default::default).plugin_definitions =
            std::mem::take(&mut resolutions.plugin_definitions);
    }
    if options.symbols.extraction.ld_lld {
        if !common_exclusions.is_empty() {
            ir.get_or_insert_with(Default::default).common_exclusions = common_exclusions;
        }
        excluded_symbols = bald_lto_symbols::order::excluded(&claimed, &resolutions, overrides_exclusion);
    }
    if (options.symbols.extraction.ld_lld || options.symbols.no_undefined_version)
        && (options.symbols.version_script.is_some()
            || options.symbols.script.is_some_and(|script| script.effective_assignments().any(|a| a.provide)))
    {
        version_definitions.extend(claimed_versions(
            storage,
            &claimed,
            &resolutions,
            options.symbols.version_script.is_some(),
            options
                .symbols
                .script
                .into_iter()
                .flat_map(|script| script.effective_assignments())
                .filter(|a| a.provide)
                .map(|a| a.name.as_bytes()),
        ));
    }
    if options.symbols.extraction.ld_lld {
        bald_lto_symbols::lld::preserve(
            storage,
            &mut kept,
            &kept_positions,
            selection.as_ref().and_then(|s| s.index_order.as_deref()),
            &claimed,
            (options.symbols.extraction.keep_commons, &native),
        )?;
    }
    let prevailing =
        options.symbols.extraction.ld_lld.then(|| bald_lto_symbols::order::prevailing(&claimed, &resolutions));
    let native_preempted = (!options.symbols.extraction.ld_lld)
        .then(|| bald_link_lto_generated::preemption::native_names(&claimed, &resolutions, &native));
    let mut generated_at = if options.symbols.extraction.ld_lld {
        kept.len()
    } else {
        let at = bald_link_lto_generated::index_order::read_frontier(
            &kept,
            &kept_positions,
            &claimed,
            selection.as_ref().and_then(|s| s.index_order.as_deref()),
            claimed_member,
        );
        bald_input_rank::plugin_insertion(&kept, at, claimed_member)
    };
    let mut generated = GeneratedInputs { objects: Vec::new(), libraries: Vec::new(), library_paths: Vec::new() };
    let has_regular = kept.iter().zip(&kept_positions).any(|(unit, &position)| {
        matches!(unit, RawInput::Object(_))
            || matches!(unit, RawInput::Member(_))
                && selection.as_ref().is_some_and(|selection| selection.live[position])
    });
    let mut gcc_objects = FxHashSet::default();
    let count = plugins.len();
    if options.symbols.extraction.ld_lld {
        bald_link_lto_generated::sections::apply(&mut plugins, &native, &claimed)?;
    }
    let mut by_plugin: Vec<Vec<(usize, Vec<c_int>)>> = (0..count).map(|_| Vec::new()).collect();
    for (handle, values) in resolutions.values {
        by_plugin[handle % count].push((handle / count, values));
    }
    for (setup, values) in plugins.iter_mut().zip(by_plugin) {
        if values.is_empty() {
            continue;
        }
        if let Some(index) = &setup.index
            && index.emit(&values)?
            && index.only
        {
            bald_env::isolated::complete()?;
            std::process::exit(0);
        }
        let shape = BackendShape { claimed_units: values.len(), claimed_bytes, has_regular };
        let output = finish_plugin(&mut setup.plugin, values, options.plugin.kind, shape, setup.gcc_wrapper.as_mut())?;
        if let Some(index) = &setup.index
            && index.finish_direct_output()?
        {
            bald_env::isolated::complete()?;
            std::process::exit(0);
        }
        if options.plugin.lld
            && options.plugin.save_temps
            && !setup.gcc
            && let Some(plan) = &setup.index
        {
            bald_link_lto_plugin::saved::native_objects(
                plan,
                options.plugin.output,
                options.plugin.arguments,
                &output.objects,
            )?;
        }
        if setup.gcc {
            gcc_objects.extend(output.objects.iter().cloned());
        }
        generated.objects.extend(output.objects);
        generated.libraries.extend(output.libraries);
        generated.library_paths.extend(output.library_paths);
    }
    let generated_count = generated.objects.len();
    let library_rescan =
        (!options.symbols.extraction.ld_lld && generated_count != 0).then_some(kept.len() + generated_count);
    if generated_count != 0 || !generated.libraries.is_empty() {
        bald_input_rank::rescan_after_plugin(&kept, generated_at, false);
    }
    for setup in &mut plugins {
        setup.gcc_wrapper = None;
        setup.resolution_file = None;
    }
    let strong =
        if options.symbols.extraction.ld_lld { lto_undefined.iter().copied().collect() } else { Default::default() };
    let saved_objects = (options.plugin.lld && options.plugin.save_temps).then(|| generated.objects.clone());
    let mut out = integrate_generated(
        input_context,
        kept,
        generated_at,
        generated,
        (options.plugin.kind, report_names.as_ref().map(|names| (options.plugin.output, names))),
        options.libraries,
        (options.symbols.wrap, &strong, &gcc_objects, native_preempted.as_ref()),
    )?;
    if !options.symbols.extraction.ld_lld {
        retain_shared(&mut out, generated_at..generated_at + generated_count, (&kept_positions, &claimed), &native);
    }
    if let Some(objects) = saved_objects {
        bald_lto_assembly::saved::select(
            options.plugin.output,
            options.plugin.arguments,
            plugins
                .iter()
                .filter_map(|setup| setup.index.as_ref())
                .flat_map(|plan| plan.inputs.iter().map(|(_, name, _)| name.as_str())),
            &objects,
        )?;
    }
    let (start, restored) = bald_link_lto_generated::pending_fat::restore(
        storage,
        &mut out,
        pending_fat,
        &kept_positions,
        (generated_at, generated_count, ordinary_position(&claimed), claimed_member),
        options.symbols.extraction,
        (&lto_undefined, &resolutions.visibility, Some(&native), !options.plugin.kind.is_relocatable()),
    )?;
    generated_at = start;
    let library_rescan = library_rescan.map(|at| at + restored);
    let plugin_count = plugins.len();
    let mut held = bald_lto_symbols::groups::preserve(
        storage,
        &mut out,
        generated_at..generated_at + generated_count,
        comdats.as_ref(),
        &claimed,
        |file| plugins[file.plugin].plugin.comdat_keys(file.handle / plugin_count),
        !options.symbols.extraction.ld_lld,
    )?;
    if options.symbols.extraction.ld_lld && !resolutions.visibility.is_empty() {
        let names: Vec<_> = resolutions
            .visibility
            .iter()
            .filter(|(name, _)| native.redefined.contains(name.as_slice()))
            .map(|(name, &visibility)| (name.as_slice(), visibility))
            .collect();
        if !names.is_empty() {
            let holder = bald_lto_comdat::object::visibility_holder(storage, &names)?;
            out.insert(generated_at, RawInput::Object(holder));
            held += 1;
        }
    }
    if let Some(prevailing) = prevailing {
        bald_lto_symbols::order::suppress_native_groups(
            storage,
            &mut out,
            generated_at..generated_at + generated_count + held,
            &prevailing,
            options.symbols.allow_multiple_definitions,
            comdats.as_ref(),
        )?;
    }
    bald_lto_symbols::apply_bindings(
        storage,
        &mut out,
        &resolutions.visibility,
        &lto_undefined,
        native.weak_references.as_deref(),
    )?;
    if library_rescan.is_some() {
        lto_undefined.extend(bald_lto_rescan::weak_member_references(&out, native.rescan_weak.as_deref()));
    }
    drop(temporary_directory);
    Ok(RunOutput {
        history,
        trace,
        raw_inputs: out,
        plugin: Some(Plugins(plugins.into_iter().map(|setup| setup.plugin).collect())),
        excluded_symbols,
        lto_objects: Objects {
            start: generated_at,
            count: generated_count + held,
            metadata: Some(Box::new(Metadata {
                reads,
                insertion_symbols,
                script_provided: selection.as_ref().and_then(|s| s.script_provided.clone()),
                script_symbols: script_symbols(
                    &claimed,
                    options.symbols.extraction.expressions,
                    selection.as_ref().and_then(|s| s.script_positions.as_deref()),
                ),
                ir,
                library_rescan: library_rescan.map(|at| at + held),
                rescan_original: claimed_member && !options.symbols.extraction.ld_lld,
                references: lto_references.into_iter().map(|name| String::from_utf8_lossy(name).into_owned()).collect(),
                undefined: wrapping::undefined(lto_undefined, options.symbols.wrap, options.symbols.extraction.ld_lld),
                version_definitions,
            })),
        },
    })
}

pub mod weak_objects;
use anyhow::{Context, Result};
use bald_address_domains::FileOffset;
use bald_args_diagnostics::Diagnostics;
use bald_dynamic::SharedObject;
use bald_elf_driver_inputs::check_shlib_undefined_with_action;
use bald_elf_map::{MapLayout, render_map};
use bald_input_types::FileRef;
use bald_layout_dyn_common::needed::{NeededLibraries, closure};
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{Placement, Segment};
use bald_layout_script_types::MemoryRegionUsage;
use bald_layout_types::{DynInfo, LinkWarning, SymtabPlan};
use bald_output_io::OutputTransaction;
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
use std::path::Path;
/// Flush the effective script's lazy diagnostics before the ELF driver's
/// existing cache-note collection and the runtime's fatal-warning check.
pub struct ScriptWarningFlush<'a> {
    source: Option<&'a bald_script_decls::LazyWarnings>,
    diagnostics: &'a Diagnostics,
}
pub fn script_warnings<'a>(elf: &'a bald_args_elf::ElfArgs, diagnostics: &'a Diagnostics) -> ScriptWarningFlush<'a> {
    ScriptWarningFlush {
        source: elf.script.script_sections.as_deref().map(|script| &script.lazy_warnings),
        diagnostics,
    }
}
impl ScriptWarningFlush<'_> {
    /// Make lazy script diagnostics available to policy checks before output opens.
    pub fn flush(&self) {
        if let Some(source) = self.source {
            for text in source.take() {
                self.diagnostics.warn(format_args!("{text}"));
            }
        }
    }
}
impl Drop for ScriptWarningFlush<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}
#[derive(Clone, Copy)]
pub struct SymbolUseOptions<'a> {
    pub trace: &'a [String],
    pub cross_reference: bool,
    pub demangle: bool,
}
#[derive(Clone, Copy)]
pub struct ExecStackOptions<'a> {
    pub requested: Option<bool>,
    /// The input whose missing `.note.GNU-stack` made the stack executable.
    pub missing: Option<&'a str>,
    pub explicit: bool,
    pub warn: bool,
    pub error: bool,
}
#[derive(Clone, Copy)]
pub struct RwxSegmentOptions<'a> {
    pub warn: bool,
    pub error: bool,
    pub output: &'a Path,
}
#[derive(Clone, Copy)]
pub struct SharedObjectOptions<'a> {
    generated_imports: Option<&'a bald_args_elf::ElfArgs>,
    /// Optional IR declarations retain their binding after backend deletion.
    strong_ir: &'a [bald_script_name::Name],
    weak_ir: &'a [Vec<u8>],
    ir_definitions: &'a [Vec<u8>],
    check_undefined: bool,
    ignore_regular: bool,
    dynamic_linker: &'a str,
    gc_sections: bool,
    unresolved_action: bald_args_elf::UndefAction,
    /// Run as ld.lld, which loads no library for DT_NEEDED.
    ld_lld: bool,
    regular_weak: Option<&'a bald_args_elf::ElfArgs>,
}
impl<'a> SharedObjectOptions<'a> {
    pub fn from_args(
        elf: &'a bald_args_elf::ElfArgs,
        interp: &'a str,
        (weak_ir, strong_ir, ir_definitions): (&'a [Vec<u8>], &'a [bald_script_name::Name], &'a [Vec<u8>]),
        has_lto: bool,
    ) -> Self {
        let ignore_regular = matches!(
            elf.linking.unresolved,
            bald_args_elf::Unresolved::IgnoreAll | bald_args_elf::Unresolved::IgnoreInObjectFiles
        ) || (elf.output_kind.is_shared()
            && !elf.linking.no_undefined
            && !matches!(
                elf.linking.unresolved,
                bald_args_elf::Unresolved::ReportAll | bald_args_elf::Unresolved::IgnoreInSharedLibs
            ));
        Self {
            generated_imports: (has_lto && !elf.linking.ld_lld && !elf.output_kind.is_relocatable() && !ignore_regular)
                .then_some(elf),
            weak_ir,
            strong_ir,
            ir_definitions,
            check_undefined: elf.checks_shlib_undefined(),
            ignore_regular,
            dynamic_linker: interp,
            gc_sections: elf.layout.gc_sections,
            unresolved_action: elf.linking.undef_action,
            ld_lld: elf.linking.ld_lld,
            regular_weak: (!elf.linking.ld_lld
                && !elf.output_kind.is_shared()
                && !elf.output_kind.is_relocatable()
                && !matches!(
                    elf.linking.unresolved,
                    bald_args_elf::Unresolved::IgnoreAll | bald_args_elf::Unresolved::IgnoreInObjectFiles
                ))
            .then_some(elf),
        }
    }
}
#[derive(Clone, Copy)]
pub struct MapOptions<'a> {
    pub lld: bool,
    pub path: Option<&'a Path>,
    pub print: bool,
    /// GNU ld's opening section: archive members and their references.
    pub archive_members: &'a [u8],
}
#[derive(Clone, Copy)]
pub struct PostLayoutOptions<'a> {
    pub symbol_uses: SymbolUseOptions<'a>,
    pub print_memory_usage: bool,
    pub exec_stack: ExecStackOptions<'a>,
    pub rwx_segments: RwxSegmentOptions<'a>,
    /// `--warn-textrel`: report an output that carries DT_TEXTREL.
    pub warn_textrel: bool,
    pub shared_objects: SharedObjectOptions<'a>,
    pub no_cross_refs: &'a [(bool, Vec<Vec<u8>>)],
    pub no_cross_refs_from: Option<(usize, &'a [usize])>,
    pub map: MapOptions<'a>,
    pub warning_entry: &'a [u8],
}
pub struct PostLayoutChecks<'a, 'link> {
    pub diagnostics: &'a Diagnostics,
    pub output_transaction: &'a OutputTransaction,
    pub post_layout: PostLayoutOptions<'a>,
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [SharedObject<'link>],
    /// What GNU ld loads for the DT_NEEDED of `dsos`.
    pub needed: &'a NeededLibraries<'link>,
    pub resolution: &'a Resolution<'link>,
}

#[derive(Clone, Copy)]
pub struct PostLayoutView<'a, 'link> {
    pub script_regions: &'a [MemoryRegionUsage],
    pub stack_exec: bool,
    pub segments: &'a [Segment],
    /// A script's PHDRS table, written in place of `segments`.
    pub script_phdrs: Option<&'a [bald_elf_abi::Phdr]>,
    pub dynamic: Option<&'a DynInfo>,
    pub symtab: &'a SymtabPlan<'link>,
    pub link_warnings: &'a [LinkWarning<'link>],
    pub map: MapLayout<'a, 'link>,
}

pub fn check<'link>(checks: PostLayoutChecks<'_, 'link>, layout: PostLayoutView<'_, 'link>) -> Result<()> {
    let PostLayoutChecks { diagnostics, output_transaction, post_layout, files, dsos, needed, resolution } = checks;
    if post_layout.shared_objects.ld_lld
        && layout.script_phdrs.is_some_and(|headers| {
            !headers.iter().any(|header| header.p_type == bald_elf_types::PT_TLS && header.p_memsz != 0)
        })
    {
        check_tls_symbols(layout.symtab, layout.dynamic, files, resolution)?;
    }
    let cross_reference = report_requested_symbol_uses(
        files,
        dsos,
        needed,
        layout.dynamic,
        post_layout.symbol_uses,
        post_layout.shared_objects.ld_lld,
    );
    print_memory_usage(layout.script_regions, post_layout.print_memory_usage);
    check_exec_stack(files, layout.stack_exec, post_layout.exec_stack, diagnostics)?;
    // The LOADs the image declares: a script's PHDRS replaces the table.
    let loads: Vec<(u32, u64)> = match layout.script_phdrs {
        Some(phdrs) => (phdrs.iter())
            .filter(|phdr| phdr.p_type == bald_elf_types::PT_LOAD)
            .map(|phdr| (phdr.p_flags, phdr.p_vaddr))
            .collect(),
        None => (layout.segments.iter()).map(|segment| (segment.flags, segment.vaddr)).collect(),
    };
    check_rwx_segments(&loads, post_layout.rwx_segments, diagnostics)?;
    if let Some(phdrs) = layout.script_phdrs {
        warn_unloaded_sections(
            phdrs,
            (layout.map.order, layout.map.outsecs),
            post_layout.rwx_segments.output,
            diagnostics,
        );
    }
    if post_layout.warn_textrel
        && layout.dynamic.is_some_and(|info| info.layout.dt_flags & bald_elf_types::DF_TEXTREL != 0)
    {
        diagnostics.warn(format_args!("creating a DT_TEXTREL in an output file"));
    }
    if !post_layout.shared_objects.ld_lld
        && layout.dynamic.is_some_and(|info| info.layout.dt_flags & bald_elf_types::DF_TEXTREL != 0)
        && layout.map.full.is_some_and(|full| !full.synthetic.iplt.keys.is_empty())
    {
        diagnostics.warn(format_args!(
            "GNU indirect functions with DT_TEXTREL may result in a segfault at runtime; recompile with -fPIE or -fPIC"
        ));
    }
    // ld.lld delivers no `.gnu.warning.SYM` messages.
    if !post_layout.shared_objects.ld_lld {
        report_link_warnings(
            files,
            layout.link_warnings,
            resolution,
            post_layout.warning_entry,
            post_layout.shared_objects.gc_sections,
            diagnostics,
        )?;
        report_dso_link_warnings(dsos, resolution, diagnostics);
    }
    check_shared_objects(
        diagnostics,
        post_layout.shared_objects,
        (files, dsos, needed),
        resolution,
        (layout.dynamic, layout.map),
    )?;
    check_cross_references(
        files,
        resolution,
        layout.map.placements,
        layout.map.outsecs,
        post_layout.no_cross_refs,
        layout.segments.first().map_or(0, |segment| segment.vaddr),
        post_layout.no_cross_refs_from,
    )?;
    write_map(
        files,
        resolution,
        layout.map,
        (post_layout.map, post_layout.symbol_uses.demangle),
        output_transaction,
        &cross_reference,
    )
}

/// Only an explicit PHDRS table can suppress an otherwise present TLS segment.
/// Inspect emitted symbols here so stripping still permits unobserved TLS data.
#[cold]
fn check_tls_symbols(
    symtab: &SymtabPlan<'_>,
    dynamic: Option<&DynInfo>,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
) -> Result<()> {
    let is_tls = |symbol: &bald_elf_abi::Sym| {
        symbol.sym_type() == bald_elf_types::STT_TLS && !symbol.is_abs() && !symbol.is_undef()
    };
    let static_tls = symtab
        .local_chunks
        .iter()
        .flat_map(|chunk| chunk.iter())
        .chain(symtab.global_syms.iter())
        .any(|(symbol, _)| is_tls(symbol));
    let dynamic_tls = dynamic.is_some_and(|info| {
        info.metadata.dynsyms.iter().any(|&index| {
            if let bald_resolve_types::Definition::Section(origin) = resolution.globals[index.index()].def {
                is_tls(&files[origin.file.index()].symbols[origin.sym.index()])
            } else {
                false
            }
        })
    });
    if static_tls || dynamic_tls {
        anyhow::bail!("STT_TLS symbol requires a PT_TLS program header");
    }
    Ok(())
}

fn report_requested_symbol_uses(
    files: &[FileRef<'_>],
    dsos: &[SharedObject<'_>],
    needed: &NeededLibraries<'_>,
    dynamic: Option<&DynInfo>,
    options: SymbolUseOptions<'_>,
    lld: bool,
) -> Vec<u8> {
    if options.trace.is_empty() && !options.cross_reference {
        return Vec::new();
    }
    let retained: rustc_hash::FxHashSet<&[u8]> = dynamic
        .into_iter()
        .flat_map(|info| {
            info.metadata.needed_off.iter().filter_map(|offset| {
                let bytes = info.metadata.dynstr.get(offset.index()..)?;
                Some(&bytes[..bytes.iter().position(|&byte| byte == 0)?])
            })
        })
        .collect();
    let kept =
        closure(dsos, |index| !dsos[index].as_needed || retained.contains(dsos[index].soname.as_slice()), needed);
    let libraries = kept.libraries(dsos, needed);
    let output = bald_elf_cross_reference::render(
        files,
        &libraries,
        options.trace,
        options.cross_reference,
        lld,
        options.demangle,
    );
    for dso in dsos {
        for name in options.trace {
            if dso.defs.contains_key(name.as_bytes()) {
                eprintln!("bald: {}: definition of {name}", dso.name);
            }
        }
    }
    output
}

fn print_memory_usage(regions: &[MemoryRegionUsage], requested: bool) {
    if !requested || regions.is_empty() {
        return;
    }
    println!("Memory region         Used Size  Region Size  %age Used");
    for region in regions {
        // ld's exact columns, so a build script that greps this table does
        // not care which linker printed it. ld has no percentage for an
        // empty region.
        let pct = if region.length == 0 {
            String::new()
        } else {
            format!(" {:>9.2}%", region.used as f64 * 100.0 / region.length as f64)
        };
        println!(
            "{:>17} {:>13} {:>12}{pct}",
            format!("{}:", region.name),
            human_size(region.used),
            human_size(region.length),
        );
    }
}

fn human_size(bytes: u64) -> String {
    for (unit, scale) in [("GB", 1u64 << 30), ("MB", 1 << 20), ("KB", 1 << 10)] {
        if bytes >= scale && bytes.is_multiple_of(scale) {
            return format!("{} {unit}", bytes / scale);
        }
    }
    format!("{bytes} B")
}

fn check_exec_stack(
    files: &[FileRef<'_>],
    executable: bool,
    options: ExecStackOptions<'_>,
    diagnostics: &Diagnostics,
) -> Result<()> {
    if !executable || !options.warn || (options.requested == Some(true) && !options.explicit) {
        return Ok(());
    }
    let culprits: Vec<&str> = files
        .iter()
        .filter(|obj| {
            obj.sections.iter().any(|section| {
                section.sh_flags & bald_elf_types::SHF_EXECINSTR != 0 && obj.section_name(section) == b".note.GNU-stack"
            })
        })
        .map(|obj| obj.name)
        .collect();
    let who = if culprits.is_empty() { "an input".to_string() } else { culprits.join(", ") };
    let what = if options.requested == Some(true) {
        "enabling an executable stack because of -z execstack".to_owned()
    } else if let (true, Some(missing)) = (culprits.is_empty(), options.missing) {
        if options.error {
            anyhow::bail!(
                "{missing}: is triggering the generation of an executable stack \
                 because it does not have a .note.GNU-stack section"
            );
        }
        format!("{missing}: missing .note.GNU-stack section implies executable stack")
    } else {
        format!("{who}: requires executable stack (because the .note.GNU-stack section is executable)")
    };
    if options.error {
        anyhow::bail!("{what}");
    }
    diagnostics.warn(format_args!("{what}"));
    Ok(())
}

fn check_rwx_segments(loads: &[(u32, u64)], options: RwxSegmentOptions<'_>, diagnostics: &Diagnostics) -> Result<()> {
    if !options.warn {
        return Ok(());
    }
    for &(flags, vaddr) in loads {
        if flags & (bald_elf_types::PF_W | bald_elf_types::PF_X) != bald_elf_types::PF_W | bald_elf_types::PF_X {
            continue;
        }
        let what = format!("{}: LOAD segment at {:#x} has RWX permissions", options.output.display(), vaddr);
        if options.error {
            anyhow::bail!("{what}");
        }
        diagnostics.warn(format_args!("{what}"));
    }
    Ok(())
}

/// GNU ld's warning for an allocated section a script's `PHDRS` put in no
/// LOAD (`:NONE`, or only a PT_NOTE): its bytes sit in the file past the
/// loaded image, and nothing maps them. An empty or NOBITS section has no
/// bytes to lose, and ld says nothing of it.
fn warn_unloaded_sections(
    phdrs: &[bald_elf_abi::Phdr],
    (order, outsecs): (&[bald_layout_merge_types::OutputSectionId], &[OutputSection]),
    output: &Path,
    diagnostics: &Diagnostics,
) {
    for id in order {
        let o = &outsecs[*id];
        if o.flags & bald_elf_types::SHF_ALLOC == 0 || o.size == 0 || o.is_nobits() {
            continue;
        }
        let loaded = phdrs.iter().any(|phdr| {
            phdr.p_type == bald_elf_types::PT_LOAD
                && phdr.p_offset <= o.offset.get()
                && o.offset + o.size <= FileOffset::new(phdr.p_offset + phdr.p_filesz)
        });
        if !loaded {
            diagnostics.warn(format_args!(
                "{}: allocated section `{}' not in segment",
                output.display(),
                o.name.escape_ascii()
            ));
        }
    }
}

/// Partial output has no post-layout checks, but still delivers GNU input
/// warnings and applies the same fatal-warning policy before publication.
/// GNU's relocatable output retains the executable-stack warning policy.
pub fn check_partial_stack(
    args: &bald_args_elf::LinkArgs<'_, '_>,
    files: &[FileRef<'_>],
    (executable, missing): (Option<bool>, Option<&str>),
    diagnostics: &Diagnostics,
) -> Result<()> {
    check_exec_stack(
        files,
        executable.unwrap_or(false),
        ExecStackOptions {
            requested: args.elf.layout.execstack,
            missing,
            explicit: args.elf.diagnostics.warn_execstack_explicit,
            warn: !args.elf.linking.ld_lld && args.elf.diagnostics.warn_execstack,
            error: args.elf.diagnostics.error_execstack,
        },
        diagnostics,
    )
}

pub fn partial_warnings(
    args: &bald_args_elf::LinkArgs<'_, '_>,
    files: &[FileRef<'_>],
    warnings: &[LinkWarning<'_>],
    resolution: &Resolution<'_>,
    diagnostics: &Diagnostics,
) -> Result<()> {
    if !args.elf.linking.ld_lld {
        let entry =
            if args.common.entry_explicit || args.common.entry_from_script { args.common.entry_name() } else { &[] };
        report_link_warnings(files, warnings, resolution, entry, args.elf.layout.gc_sections, diagnostics)?;
    }
    if bald_args_diagnostics::warnings_block_output(
        args.common.fatal_warnings,
        diagnostics.fatal_warnings(),
        !args.elf.linking.ld_lld && args.elf.linking.noinhibit_exec,
    ) {
        return Err(bald_error::fatal_warnings().into());
    }
    Ok(())
}

fn report_link_warnings(
    files: &[FileRef<'_>],
    warnings: &[LinkWarning<'_>],
    resolution: &Resolution<'_>,
    entry: &[u8],
    gc: bool,
    diagnostics: &Diagnostics,
) -> Result<()> {
    for object in files.iter().filter(|o| o.name_flags.gnu_warnings()) {
        if let Some((index, _)) =
            object.sections.iter().enumerate().find(|(_, h)| object.section_name(h) == b".gnu.warning")
        {
            let text = String::from_utf8_lossy(object.section_bytes(index)?);
            diagnostics.warn(format_args!("{}: warning: {}", object.name, text.trim_end_matches('\0')));
        }
    }
    let all_warnings;
    let warnings = if gc {
        // GNU diagnostics belong to the input's warning contract even when
        // GC collects the allocated message section. No ordinary link scans
        // extra section names; the GC route first screens each string table.
        all_warnings = collect_link_warnings(files)?;
        &all_warnings
    } else {
        warnings
    };
    // `.gnu.warning.SYM`: report a warning only when some other input
    // references the symbol, not merely because its defining object exists.
    for warning in warnings {
        let symbol = warning.symbol;
        let referenced = symbol == entry
            || resolution
                .lookup(symbol)
                .is_some_and(|global| global.strong_reference() == Some(bald_resolve_types::StrongReference::Forced))
            || files.par_iter().any(|object| {
                object.symbols[object.first_global.min(object.symbols.len())..].iter().any(|candidate| {
                    let tail = object.sym_name_tail(candidate);
                    candidate.is_undef()
                        && candidate.binding() != bald_elf_types::STB_WEAK
                        && tail.starts_with(symbol)
                        && tail.get(symbol.len()) == Some(&0)
                })
            });
        if referenced {
            let text = String::from_utf8_lossy(warning.text);
            let text = text.trim_end_matches('\0');
            diagnostics.warn(format_args!("{text}"));
        }
    }
    Ok(())
}

fn collect_link_warnings<'link>(files: &[FileRef<'link>]) -> Result<Vec<LinkWarning<'link>>> {
    let mut warnings = Vec::new();
    for object in files {
        // Parsing flags every section named `.gnu.warning*`; most objects
        // have none, so their string tables need no search.
        if !object.name_flags.gnu_warnings() || memchr::memmem::find(object.shstrtab, b".gnu.warning.").is_none() {
            continue;
        }
        for (index, header) in object.sections.iter().enumerate() {
            if !bald_layout_bin_names::name_irrelevant_type(header.sh_type)
                && let Some(symbol) = object.section_name(header).strip_prefix(b".gnu.warning.")
            {
                warnings.push(LinkWarning { symbol, text: object.section_bytes(index)? });
            }
        }
    }
    Ok(warnings)
}

fn report_dso_link_warnings(dsos: &[SharedObject<'_>], resolution: &Resolution<'_>, diagnostics: &Diagnostics) {
    for (index, dso) in dsos.iter().enumerate() {
        for &(symbol, text) in dso.link_warnings() {
            let Some(global) = resolution.lookup(symbol) else {
                continue;
            };
            // A weak reference does not trigger GNU's warning. Neither does
            // a warning in a library whose definition lost to another input.
            if global.strong_reference().is_some()
                && matches!(global.def, Definition::Dynamic { source, .. }
                    if source.dso().is_some_and(|id| id.index() == index))
            {
                diagnostics.warn(format_args!("{}", String::from_utf8_lossy(text).trim_end_matches('\0')));
            }
        }
    }
}

fn check_shared_objects<'link>(
    diagnostics: &Diagnostics,
    options: SharedObjectOptions<'_>,
    (files, dsos, needed): (&[FileRef<'link>], &[SharedObject<'link>], &NeededLibraries<'link>),
    resolution: &Resolution<'link>,
    (dynamic, map): (Option<&DynInfo>, MapLayout<'_, 'link>),
) -> Result<()> {
    if dsos.is_empty() {
        return Ok(());
    }
    let weak = options.regular_weak.map(|elf| weak_objects::candidates(resolution, elf)).unwrap_or_default();
    if !options.check_undefined && weak.is_empty() && options.generated_imports.is_none() {
        return Ok(());
    }
    // GNU ld keeps those and, transitively, what it loaded for them (layout
    // warned of an entry one of those needs that it could not find). LLD 23
    // checks every library on the line, an --as-needed one it drops too,
    // whose DT_NEEDED entries all name libraries on the line: one whose
    // dependency it has not seen may rely on that for anything.
    let kept: Vec<&SharedObject<'link>> = if options.ld_lld {
        let kept: Vec<_> = (dsos.iter())
            .filter(|dso| (dso.needed.iter()).all(|needed| dsos.iter().any(|other| other.soname.as_slice() == *needed)))
            .collect();
        if let Some(dynamic) = dynamic {
            check_non_exported(
                diagnostics,
                files,
                (dsos, &kept),
                resolution,
                dynamic,
                options.unresolved_action != bald_args_elf::UndefAction::Fail,
            )?;
        }
        kept
    } else {
        let retained: rustc_hash::FxHashSet<&[u8]> = dynamic
            .into_iter()
            .flat_map(|dynamic| {
                dynamic.metadata.needed_off.iter().filter_map(|&offset| {
                    let tail = dynamic.metadata.dynstr.get(offset.index()..)?;
                    let end = tail.iter().position(|&byte| byte == 0).unwrap_or(tail.len());
                    tail.get(..end)
                })
            })
            .collect();
        let kept = closure(dsos, |index| retained.contains(dsos[index].soname.as_slice()), needed);
        kept.libraries(dsos, needed)
    };
    if let (Some(elf), Some(dynamic)) = (options.generated_imports, dynamic) {
        weak_objects::check_imports(
            diagnostics,
            elf,
            (files, resolution),
            (dsos, &kept),
            (&dynamic.metadata.dynsyms, options.strong_ir, map),
        )?;
    }
    if let Some(elf) = options.regular_weak {
        weak_objects::check(diagnostics, elf, files, resolution, &kept, map, &weak)?;
    }
    if !options.check_undefined {
        return Ok(());
    }
    check_shlib_undefined_with_action(
        diagnostics,
        options.dynamic_linker,
        (dsos, &kept, options.ld_lld),
        resolution,
        (options.gc_sections, options.ignore_regular, options.weak_ir, options.ir_definitions),
        options.unresolved_action,
    )
}

/// ld.lld's check of what the `checked` libraries reference, kept or
/// dropped: a strong, unversioned reference no library defines must not
/// bind to a definition the executable keeps out of `.dynsym` (hidden,
/// internal, `local:` in the version script, or --exclude-libs).
fn check_non_exported(
    diagnostics: &Diagnostics,
    files: &[FileRef<'_>],
    (dsos, checked): (&[SharedObject<'_>], &[&SharedObject<'_>]),
    resolution: &Resolution<'_>,
    dynamic: &DynInfo,
    warn: bool,
) -> Result<()> {
    let exports: rustc_hash::FxHashSet<_> = dynamic
        .metadata
        .exports
        .iter()
        .copied()
        .map(|id| bald_layout_dyn_common::export_versions::exported_spelling(files, resolution, id))
        .collect();
    let mut found = Vec::new();
    for dso in checked {
        for reference in &dso.refs {
            if reference.kind != bald_dynamic::DsoRefKind::Strong
                || reference.versioned
                || dsos.iter().any(|other| other.defs.contains_key(reference.name))
            {
                continue;
            }
            let Some(gidx) = resolution.lookup_idx(reference.name) else {
                continue;
            };
            if exports.contains(&bald_layout_dyn_common::export_versions::exported_spelling(files, resolution, gidx)) {
                continue;
            }
            let Some(file) = bald_layout_dyn_common::definition_file(files, resolution, gidx) else {
                continue;
            };
            // A `.symver` default exports another spelling of the name.
            if !exports.contains(&gidx)
                && !bald_layout_dyn_common::default_version_alias(files, resolution, gidx)
                    .is_some_and(|alias| exports.contains(&alias))
            {
                found.push(format!(
                    "non-exported symbol '{}' in '{}' is referenced by DSO '{}'",
                    diagnostics.symbol(reference.name),
                    file.name,
                    dso.name
                ));
            }
        }
    }
    if warn || found.is_empty() {
        for text in found {
            diagnostics.warn(format_args!("{text}"));
        }
        return Ok(());
    }
    anyhow::bail!("{}", diagnostics.apply_error_limit(found).join("\n"));
}

fn check_cross_references<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
    outsecs: &[OutputSection],
    rules: &[(bool, Vec<Vec<u8>>)],
    base: u64,
    from: Option<(usize, &[usize])>,
) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    bald_elf_cross_refs::check_after(
        files,
        resolution,
        placements,
        outsecs,
        base,
        rules,
        bald_elf_cross_refs::BoundPolicy::Final,
        from,
    )
}

fn write_map(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    layout: MapLayout<'_, '_>,
    (options, demangle): (MapOptions<'_>, bool),
    output_transaction: &OutputTransaction,
    cross_reference: &[u8],
) -> Result<()> {
    if options.path.is_none() && !options.print {
        if !cross_reference.is_empty() {
            std::io::Write::write_all(&mut std::io::stdout().lock(), cross_reference)?;
        }
        return Ok(());
    }
    let map =
        [options.archive_members, &render_map(files, resolution, layout, (options.lld, demangle)), cross_reference]
            .concat();
    if let Some(path) = options.path {
        bald_output_io::write_artifact(path, &map, output_transaction)
            .with_context(|| format!("cannot write map file {}", path.display()))?;
    }
    if options.print {
        std::io::Write::write_all(&mut std::io::stdout().lock(), &map)?;
    }
    Ok(())
}

#[cfg(test)]
mod lazy_warning_tests {
    use super::ScriptWarningFlush;
    use bald_args_diagnostics::Diagnostics;
    use bald_script_decls::LazyWarnings;

    #[test]
    fn actual_script_warnings_enter_normal_policy_and_cache_retention() {
        let warnings = LazyWarnings::default();
        warnings.push("lazy missing-region diagnostic".to_owned());
        let diagnostics = Diagnostics::default();
        diagnostics.retain_warnings();
        {
            let _flush = ScriptWarningFlush { source: Some(&warnings), diagnostics: &diagnostics };
        }
        assert_eq!(diagnostics.fatal_warnings(), 1);
        assert_eq!(diagnostics.take_retained_warnings(), ["lazy missing-region diagnostic"]);
        assert!(warnings.take().is_empty());
    }

    #[test]
    fn explicit_pre_output_flush_is_counted_once_under_normal_and_suppressed_policy() {
        for silenced in [false, true] {
            let warnings = LazyWarnings::default();
            warnings.invalid_memory_field(b"R", true);
            let diagnostics = Diagnostics::default();
            diagnostics.retain_warnings();
            if silenced {
                diagnostics.silence();
            }
            let flush = ScriptWarningFlush { source: Some(&warnings), diagnostics: &diagnostics };
            flush.flush();
            flush.flush();
            assert_eq!(diagnostics.fatal_warnings(), u64::from(!silenced));
            assert!(warnings.take().is_empty());
            drop(flush);
            assert_eq!(diagnostics.fatal_warnings(), u64::from(!silenced));
            assert_eq!(diagnostics.take_retained_warnings().len(), usize::from(!silenced));
        }
    }

    #[test]
    fn silenced_lazy_warnings_are_neither_counted_nor_retained() {
        let warnings = LazyWarnings::default();
        warnings.push("silenced diagnostic".to_owned());
        let diagnostics = Diagnostics::default();
        diagnostics.retain_warnings();
        diagnostics.silence();
        {
            let _flush = ScriptWarningFlush { source: Some(&warnings), diagnostics: &diagnostics };
        }
        assert_eq!(diagnostics.fatal_warnings(), 0);
        assert!(diagnostics.take_retained_warnings().is_empty());
    }
}

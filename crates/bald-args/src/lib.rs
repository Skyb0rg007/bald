//! Command-line argument parsing.
//! We accept the subset of GNU ld's interface that Bald implements or whose
//! requested behavior is already an invariant. Output- or diagnostic-changing
//! options are rejected explicitly instead of being silently consumed.

use bald_args_pe_options::slash;

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
use std::ops::ControlFlow;
use std::path::PathBuf;

use bald_args_common::{CommonArgs, Input, InputKind};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{
    Bsymbolic, DiagnosticsArgs, DynamicArgs, ElfArgs, LayoutArgs, LinkingArgs, Magic,
    OptimizationArgs, OrphanHandling, OutputKind, ScriptArgs, SectionOrder,
};
use bald_args_elf_formats::RawFormat;
use bald_args_types::Args;

use bald_args_spelling::canonical_option;
use bald_args_state::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputState,
    OptimizationState, ParseAction, ParseState, PrintRequest, ScriptState,
};
use bald_args_values::{VERSION, expand_sysroot_path, print_text};

/// `Continue` carries a link to execute; `Break` carries the complete stdout
/// response requested by an informational option such as `--help`.
pub type ParseOutcome<'arg> = ControlFlow<String, Args<'arg>>;

pub fn parse<'arg, I: Iterator<Item = &'arg str>>(
    argv: I,
) -> bald_error::Result<ParseOutcome<'arg>> {
    parse_with_diagnostics(&Diagnostics::default(), argv)
}

pub fn parse_with_diagnostics<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &Diagnostics,
    argv: I,
) -> bald_error::Result<ParseOutcome<'arg>> {
    let program = std::env::args_os().next();
    parse_with_diagnostics_and_program(diagnostics, argv, program.as_deref())
}

/// Parse with the already-loaded original argv[0], preserving MinGW defaults.
pub fn parse_with_diagnostics_and_program<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &Diagnostics,
    argv: I,
    program: Option<&std::ffi::OsStr>,
) -> bald_error::Result<ParseOutcome<'arg>> {
    parse_with_diagnostics_inner(diagnostics, argv, program).with_kind(ErrorKind::InvalidInvocation)
}

fn parse_with_diagnostics_inner<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &Diagnostics,
    argv: I,
    program: Option<&std::ffi::OsStr>,
) -> Result<ParseOutcome<'arg>> {
    // `--chroot` applies to every file the parser reads, however late it
    // appears on the command line.
    let argv: Vec<&'arg str> = argv.collect();
    let chroot = bald_chroot::prescan(argv.iter().copied());
    let pe_gnu = bald_args_pe_gnu::emulation(program, &argv);
    let lld = program.is_some_and(names_ld_lld);
    let mut argv = argv.into_iter();
    match parse_options(
        diagnostics,
        (chroot, pe_gnu, slash::Flags::for_program(program), lld),
        &mut bald_args_spelling::JoinedValues::new(&mut argv, lld),
    )? {
        ControlFlow::Continue(mut state) => {
            if state.common.print_version {
                if state.input.inputs.is_empty() {
                    return Ok(ControlFlow::Break(print_text(PrintRequest::Version)));
                }
                use std::io::Write as _;
                let _ = writeln!(std::io::stdout(), "{VERSION}");
            }
            if let Some(error) = &state.optimization.emulation_error {
                bail!("{error}");
            }
            state.finish_options().map_err(anyhow::Error::msg)?;
            let mut args = finish_parse(diagnostics, state, pe_gnu)?;
            if lld {
                args.elf.dynamic.lld_binding_defaults();
            }
            if let Some(script) = &mut args.elf.dynamic.version_script {
                script.lld = lld;
            }
            Ok(ControlFlow::Continue(args))
        }
        ControlFlow::Break(request) => Ok(ControlFlow::Break(print_text(request))),
    }
}

type OptionsOutcome<'arg> = ControlFlow<PrintRequest, ParseState<'arg>>;
fn parse_options<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &Diagnostics,
    (chroot, pe_gnu, mut pe_flags, lld): (Option<PathBuf>, bool, slash::Flags, bool),
    argv: &mut bald_args_spelling::JoinedValues<'_, 'arg, I>,
) -> Result<OptionsOutcome<'arg>> {
    let mut state = ParseState::default();
    state.common.chroot = chroot;
    state.set_lld(lld);

    while let Some(arg) = argv.next() {
        // Relative files and nested absolute paths cannot be options. Avoid
        // PE option dispatch and lowercasing for ordinary absolute inputs.
        if !arg.starts_with(['-', '/']) || slash::is_nested_absolute_path(arg) {
            state.input.push_file(arg);
            continue;
        }
        // Record token identity here, where operands and files after `--`
        // have already been consumed by their owning option. Text alone
        // cannot distinguish a statistics switch from a symbol or filename.
        if matches!(
            arg,
            "--stats" | "-stats" | "-print_statistics" | "--no-fork"
        ) || arg.starts_with("-plugin-opt=-fresolution=")
        {
            state.relink_ignored_args.push(arg);
        }
        let arg = if arg.starts_with('-') {
            argv.split(arg)
        } else {
            arg
        };
        let original_arg = arg;
        let canonical = canonical_option(arg, lld);
        let arg = canonical.as_deref().unwrap_or(arg);
        state.input.lld_options |= bald_args_spelling::lld_only_option(arg);
        if matches!(arg, "--color-diagnostics" | "--no-color-diagnostics") {
            diagnostics.set_color(arg == "--color-diagnostics");
            continue;
        }
        if let Some(when) = arg.strip_prefix("--color-diagnostics=") {
            diagnostics.set_color(match when {
                "always" => true,
                "never" => false,
                "auto" => std::io::IsTerminal::is_terminal(&std::io::stderr()),
                other => bail!("--color-diagnostics={other}: expected always, never or auto"),
            });
            continue;
        }
        if let Some(on) = bald_args_spelling::demangle_option(arg) {
            diagnostics.set_demangle(on);
            state.macho.demangle = on;
            continue;
        }
        if bald_args_lto::handle(arg, argv, &mut state, pe_gnu)? {
            state.pe.lld_link |= arg.starts_with('/');
            continue;
        }
        // Not `-l ldmingw`: lld-link's switch to MinGW semantics.
        if arg.eq_ignore_ascii_case("-lldmingw") || arg.eq_ignore_ascii_case("/lldmingw") {
            (state.pe.lld_link, state.pe.lld_mingw, state.pe.auto_import) = (true, true, true);
            state.pe.stdcall.mingw = true;
            continue;
        }
        if let Some(options) =
            bald_args_pe_compat::mingw_option(arg, pe_gnu, || argv.next(), &mut state.pe)?
        {
            pe_flags.gnu_option(arg);
            // A few short strings, which the parse state borrows for good.
            for option in options.into_iter().map(|o| &*Box::leak(o.into_boxed_str())) {
                if !slash::handle(option, &mut state, diagnostics, &mut pe_flags)? {
                    slash::check_input(option)?;
                    state.input.push_file(option);
                }
            }
            continue;
        }
        if slash::handle(original_arg, &mut state, diagnostics, &mut pe_flags)? {
            continue;
        }
        // Any other slash form is an absolute path.
        if !arg.starts_with('-') {
            slash::check_input(arg)?;
            state.input.push_file(original_arg);
            continue;
        }
        // A PE emulation's long options with one dash (GNU's getopt_long_only).
        let long = pe_gnu.then(|| bald_args_pe_gnu::long_option(arg)).flatten();
        let arg = long.as_deref().unwrap_or(arg);
        // One dash or two: the same option either way.
        pe_flags.gnu_option(arg);
        match bald_args_parse_a::handle(
            diagnostics,
            arg,
            argv,
            bald_args_parse_a::State {
                input: &mut state.input,
                common: &mut state.common,
                elf_layout: &mut state.elf_layout,
                elf_link: &mut state.elf_link,
                elf_dynamic: &mut state.elf_dynamic,
                diagnostics: &mut state.diagnostics,
                macho: &mut state.macho,
            },
        )? {
            ParseAction::Handled => continue,
            ParseAction::Print(request) => return Ok(ControlFlow::Break(request)),
            ParseAction::Unrecognized => {}
        }
        match bald_args_parse_b::handle(
            diagnostics,
            arg,
            argv,
            bald_args_parse_b::State {
                input: &mut state.input,
                input_stack: &mut state.input_stack,
                common: &mut state.common,
                diagnostics: &mut state.diagnostics,
                elf_dynamic: &mut state.elf_dynamic,
                elf_layout: &mut state.elf_layout,
                elf_link: &mut state.elf_link,
                macho: &mut state.macho,
                optimization: &mut state.optimization,
                pe: &mut state.pe,
            },
        )? {
            ParseAction::Handled => continue,
            ParseAction::Print(request) => return Ok(ControlFlow::Break(request)),
            ParseAction::Unrecognized => {}
        }
        bald_args_parse_c::handle(
            diagnostics,
            arg,
            argv,
            bald_args_parse_c::State {
                input: &mut state.input,
                common: &mut state.common,
                diagnostics: &mut state.diagnostics,
                elf_dynamic: &mut state.elf_dynamic,
                elf_layout: &mut state.elf_layout,
                elf_link: &mut state.elf_link,
                macho: &mut state.macho,
                optimization: &mut state.optimization,
                pe: &mut state.pe,
                script: &mut state.script,
            },
        )?;
    }
    anyhow::ensure!(
        !(lld && state.common.shared && state.elf_layout.pie),
        "-shared and -pie may not be used together"
    );
    slash::finish(&mut state, pe_flags)?;
    Ok(ControlFlow::Continue(state))
}

struct FinalizedPaths {
    auxiliary_files: Vec<PathBuf>,
    separate_debug_file: Option<PathBuf>,
    time_trace: Option<PathBuf>,
}

/// Apply cross-option and linker-script semantics after positional parsing,
/// while the related state is still grouped by concern.
fn finalize_state(diagnostics: &Diagnostics, state: &mut ParseState<'_>) -> Result<FinalizedPaths> {
    // STARTUP(file) in a script is an input, and the first one of all.
    if let Some(file) = state.script.startup_file.take() {
        if let Some(position) = &mut state.script.script_position {
            *position += 1;
        }
        state.input.inputs.insert(
            0,
            Input {
                kind: InputKind::File(file.into()),
                direct: false,
                script_applied: false,
                as_needed: false,
                copy_needed: false,
                weak: false,
                whole_archive: false,
                link_static: false,
                binary: false,
                lazy: false,
                group: 0,
            },
        );
    }
    if !state.common.output_explicit
        && let Some(output) = state.script.output_from_script.take()
    {
        state.common.output = PathBuf::from(output);
        state.common.output_explicit = true;
    }
    let dynamic = &mut state.elf_dynamic;
    let ordered_defsyms_only = bald_args_script::ordered_defsym_assignments(
        &mut state.script.script_sections,
        dynamic,
        state.common.relocatable,
    )?;
    state.script.defsyms_only = bald_args_script::add_defsym_assignments(
        &mut state.script.script_sections,
        &dynamic.defsym_exprs,
        &mut dynamic.defsyms,
        &mut dynamic.defsym_aliases,
        state.common.relocatable,
    )? || ordered_defsyms_only;
    let sections = state.script.script_sections.as_mut();
    bald_script_wrap::rename_references(sections, &mut dynamic.defsym_aliases, &dynamic.wrap);
    if let (Some(size), Some(sections)) = (
        state.elf_link.z.common_page_size,
        state.script.script_sections.as_mut(),
    ) {
        sections.set_common_page_size(size);
    }
    bald_args_script::apply_address_overrides(state);
    (state.script.warnings.drain(..)).for_each(|w| diagnostics.warn(format_args!("{w}")));
    bald_args_script::check_insert_phdrs(state.script.script_sections.as_ref())?;
    match (
        state.elf_link.orphan_handling,
        state.script.script_sections.as_mut(),
    ) {
        (OrphanHandling::Place, _) => {}
        (OrphanHandling::Discard, Some(sections)) if sections.insert().is_none() => {
            sections.set_discard_orphans();
        }
        _ => {}
    }
    bald_args_script::load_script_named_files(state);
    // RELR records only word-aligned places; R_X86_64_32 fields need not be.
    if state.elf_link.z.flags.no_reloc_overflow && state.elf_link.z.pack_relative_relocs {
        bail!("-z noreloc-overflow cannot be combined with -z pack-relative-relocs");
    }
    if let (order @ (SectionOrder::SortByName | SectionOrder::SortByAlignment), Some(sections)) = (
        &state.elf_layout.section_order,
        state.script.script_sections.as_mut(),
    ) {
        bald_script_sort_section::apply(sections, *order == SectionOrder::SortByAlignment);
    }
    // `OUTPUT_FORMAT(binary)` and the other raw formats choose the image,
    // unless `--oformat` already did; they name no ELF target to check.
    let targets = &mut state.script.script_targets;
    let raw = targets.iter().find_map(|name| RawFormat::from_name(name));
    targets.retain(|name| RawFormat::from_name(name).is_none());
    state.optimization.oformat = state.optimization.oformat.or(raw);
    // ld builds `.eh_frame_hdr` only when asked (gcc asks for dynamic
    // links), and a replacing script lays out what ld's would.
    if !state.elf_layout.eh_frame_hdr_explicit
        && (state.optimization.oformat.is_some()
            || state
                .script
                .script_sections
                .as_ref()
                .is_some_and(|sc| sc.insert().is_none()))
    {
        state.elf_layout.eh_frame_hdr = false;
    }
    state.take_script_entry();
    if !state.elf_dynamic.version_text.is_empty() {
        state.elf_dynamic.version_script = Some(
            bald_version_script::VersionScript::parse(&state.elf_dynamic.version_text.join("\n"))
                .context("version script")?,
        );
    }
    // --default-symver versions what the script leaves unversioned, not
    // what it hides: the soname is a version unmatched globals take. Without
    // one, GNU ld names the version after the output file, as its verdef.
    if state.elf_link.default_symver {
        let output = &state.common.output;
        let name = state.common.soname.clone().unwrap_or_else(|| {
            let base = output.file_name().unwrap_or(output.as_os_str());
            base.to_string_lossy().into_owned()
        });
        let script = state.elf_dynamic.version_script.take().unwrap_or_default();
        state.elf_dynamic.version_script = Some(script.with_default_version(&name));
    }
    if state.input.inputs.is_empty() {
        bail!("no input files");
    }
    if state.elf_link.inhibit_common && !state.common.shared {
        bail!("--no-define-common may not be used without -shared");
    }
    bald_args_script::expand_sysroot_inputs(
        &mut state.input.inputs,
        state.elf_link.sysroot.as_deref(),
    );
    for directory in &mut state.input.lib_dirs {
        *directory = expand_sysroot_path(directory, state.elf_link.sysroot.as_deref());
    }
    // --chroot: an output named by absolute path is written under the root
    // too, as mold writes it; relative names stay in the working directory.
    let root = state.common.chroot.clone();
    bald_chroot::rebase(root.as_deref(), &mut state.common.output);
    for path in [
        &mut state.common.map_file,
        &mut state.common.dependency_file,
        &mut state.diagnostics.separate_debug_file,
    ]
    .into_iter()
    .flatten()
    {
        bald_chroot::rebase(root.as_deref(), path);
    }
    let beside_output = |suffix: &str| {
        let mut path = state.common.output.clone().into_os_string();
        path.push(suffix);
        PathBuf::from(path)
    };
    // mold's --repro: the --reproduce archive, named as mold names its own.
    if state.common.repro && state.common.reproduce.is_none() {
        state.common.reproduce = Some(beside_output(".repro.tar"));
    }
    let separate_debug_file = state.diagnostics.separate_debug_on.then(|| {
        state
            .diagnostics
            .separate_debug_file
            .take()
            .unwrap_or_else(|| beside_output(".dbg"))
    });
    let time_trace = state.common.time_trace_on.then(|| {
        state
            .common
            .time_trace
            .take()
            .unwrap_or_else(|| beside_output(".time-trace"))
    });
    Ok(FinalizedPaths {
        auxiliary_files: std::mem::take(&mut state.common.aux_files),
        separate_debug_file,
        time_trace,
    })
}

fn build_common_args<'arg>(
    inputs: Vec<Input<'arg>>,
    library_dirs: Vec<PathBuf>,
    state: CommonState,
    auxiliary_files: Vec<PathBuf>,
    time_trace: Option<PathBuf>,
    no_section_headers: bool,
    allow_multiple_def: bool,
) -> CommonArgs<'arg> {
    let CommonState {
        output,
        output_explicit,
        entry,
        strip_all,
        strip_debug,
        strip_debug_gdb,
        discard_locals,
        temporaries,
        stats,
        fork,
        quick_exit,
        threads,
        icf,
        llvm_options,
        fatal_warnings,
        dependency_file,
        no_warnings,
        shared,
        soname,
        rpath,
        aux_hash: _,
        aux_files: _,
        time_trace: _,
        time_trace_on: _,
        time_trace_granularity,
        reproduce,
        repro: _,
        init,
        map_file,
        trace,
        image_base,
        entry_explicit,
        thumb_entry,
        entry_from_script,
        relocatable,
        chroot,
        print_version: _,
        shared_seen: _,
        lld: _,
    } = state;
    CommonArgs {
        inputs,
        lib_dirs: library_dirs,
        output_name: output.clone(),
        output,
        output_explicit,
        entry,
        entry_explicit,
        thumb_entry,
        entry_from_script,
        strip_all: strip_all || no_section_headers,
        strip_debug,
        strip_debug_gdb,
        discard_locals,
        temporaries,
        stats,
        icf,
        llvm_options,
        fork,
        quick_exit,
        threads,
        fatal_warnings,
        no_warnings,
        dependency_file,
        time_trace,
        time_trace_granularity,
        reproduce,
        aux_files: auxiliary_files,
        shared,
        soname,
        rpath,
        allow_multiple_def,
        init,
        map_file,
        trace,
        image_base,
        relocatable,
        chroot,
    }
}

struct ElfBuildStates {
    layout: ElfLayoutState,
    link: ElfLinkState,
    dynamic: ElfDynamicState,
    diagnostics: DiagnosticsState,
    script: ScriptState,
    optimization: OptimizationState,
}

fn build_elf_args(
    states: ElfBuildStates,
    output_kind: OutputKind,
    separate_debug_file: Option<PathBuf>,
    aux_hash: u64,
) -> ElfArgs {
    let ElfBuildStates {
        layout,
        link,
        dynamic,
        diagnostics,
        script,
        optimization,
    } = states;
    let ElfLayoutState {
        gc_sections,
        static_mode,
        dynamic_linker,
        dynamic_linker_given,
        pie: _,
        build_id,
        package_metadata,
        magic,
        unique,
        section_order,
        compress_rules,
        symbol_order,
        section_ordering,
        warn_symbol_ordering,
        print_icf_sections,
        keep_unique,
        ignore_data_address_equality,
        spare_program_headers,
        rosegment,
        eh_frame_hdr,
        eh_frame_hdr_explicit: _,
        hash_style,
        compress_debug,
        section_start,
        section_start_short: _,
        content,
        mut control,
    } = layout;
    let ElfLinkState {
        retain_symbols,
        undef_action,
        allow_shlib_undefined,
        report_shlib_undefined,
        just_symbols,
        z,
        print_gc_sections,
        orphan_handling,
        verbose,
        gc_keep_exported,
        ignore_unresolved,
        cmse_implib,
        in_implib,
        export_dynamic,
        sysroot,
        spare_dynamic_tags,
        unresolved,
        fini,
        incremental,
        force_common,
        fortran_common,
        sort_common,
        inhibit_common,
        default_symver: _,
        dependent_libraries,
        gnu_unique,
        no_cross_refs,
        plugin,
        plugin_opts,
    } = link;
    let ElfDynamicState {
        rpath_link,
        legacy_rpath,
        audit,
        depaudit,
        filter,
        auxiliary,
        version_script,
        version_text: _,
        dynamic_list,
        dynamic_list_symbolic,
        dynamic_data,
        dynamic_list_explicit,
        no_undefined_version,
        wrap,
        defsyms,
        defsym_aliases,
        defsym_exprs: _,
        defsym_order: _,
        defsyms_before_script: _,
        bsymbolic,
        undefined,
        require_defined,
        exclude_libs,
        undefined_glob,
    } = dynamic;
    let DiagnosticsState {
        warn_execstack,
        warn_execstack_explicit,
        error_execstack,
        warn_textrel,
        warn_common,
        warn_rwx_segments,
        warn_rwx_explicit,
        error_rwx_segments,
        print_archive_stats,
        why_extract,
        print_symbol_counts,
        gdb_index,
        debug_names,
        separate_debug_file: _,
        separate_debug_on: _,
        print_map,
        why_live,
        error_limit,
        save_temps,
        print_symbol_order,
        trace_symbols,
        cref,
        print_dependencies,
    } = diagnostics;
    let ScriptState {
        script_sections,
        script_targets,
        startup_file: _,
        output_from_script: _,
        script_entry: _,
        linker_version: _,
        force_group_allocation,
        script_position: _,
        defsyms_only,
        insert_text: _,
        warnings: _,
        search_dirs: (search_dirs, replaces_default_script),
    } = script;
    let OptimizationState {
        unique_orphans,
        relax,
        relax_gp,
        branch_to_branch,
        opt_level,
        optimize_bb_jumps,
        fix_cortex_a53_843419,
        fix_cortex_a53_843419_adr,
        arm,
        fix_cortex_a53_835769,
        big_endian,
        arm_be8,
        emulation_big_endian,
        emulation_error: _,
        remap_inputs,
        android_relr_tags,
        memtag_mode,
        memtag_heap,
        memtag_stack,
        execute_only,
        balanced_order,
        call_graph_profile_sort,
        call_graph_order,
        oformat,
        print_memory_usage,
        check_sections,
        emit_relocs,
    } = optimization;
    control.keep_text_section_prefix = z.keep_text_section_prefix;
    control.separate_code = z.separate_code;
    // --section-order lays out an image with no page-aligned RELRO region to
    // protect, so it turns RELRO off unless -z relro/norelro said otherwise.
    // -N/-n leave no page boundary to protect at, so no RELRO (lld's rule;
    // in an -N image's single RWX segment, the loader's mprotect would take
    // the code's execute permission away).
    let relro =
        z.relro && (control.section_order.is_empty() || z.relro_explicit) && magic == Magic::Normal;
    ElfArgs {
        output_kind,
        layout: LayoutArgs {
            gc_sections,
            dynamic_linker,
            dynamic_linker_given,
            execstack: if z.flags.execstack_if_needed && z.execstack != Some(true) {
                None
            } else {
                z.execstack
            },
            no_section_headers: z.no_section_headers,
            section_order,
            compress_rules,
            unique,
            symbol_order,
            section_ordering,
            warn_symbol_ordering,
            print_icf_sections,
            keep_unique,
            ignore_data_address_equality,
            spare_program_headers,
            rosegment,
            magic,
            package_metadata,
            build_id,
            relro,
            eh_frame_hdr,
            now: z.now,
            pack_relative_relocs: z.pack_relative_relocs,
            android_packed_relocs: z.android_packed_relocs,
            mark_plt: z.mark_plt,
            hash_style,
            compress_debug,
            section_start,
            control,
            max_page_size: z.max_page_size,
            content,
        },
        linking: LinkingArgs {
            static_mode,
            undef_action,
            verbose,
            gc_keep_exported,
            ignore_unresolved,
            cmse_implib,
            in_implib,
            out_implib: None,
            orphan_handling,
            print_gc_sections,
            z_flags: z.flags,
            just_symbols,
            allow_shlib_undefined,
            report_shlib_undefined,
            ld_lld: false,
            lld_bracket_error: None,
            lld_options: false,
            retain_symbols,
            sysroot,
            export_dynamic,
            no_undefined: z.no_undefined,
            spare_dynamic_tags,
            unresolved,
            fini,
            incremental,
            force_common,
            fortran_common,
            sort_common,
            dependent_libraries,
            gnu_unique,
            no_define_common: inhibit_common,
            no_cross_refs,
            plugin,
            plugin_opts,
        },
        dynamic: DynamicArgs {
            rpath_link,
            legacy_rpath,
            run_path: None,
            audit,
            depaudit,
            filter,
            auxiliary,
            version_script,
            dynamic_list,
            dynamic_data: dynamic_data
                || (matches!(
                    bsymbolic,
                    Bsymbolic::Functions | Bsymbolic::NonWeakFunctions
                ) && !dynamic_list_explicit),
            dynamic_list_symbolic,
            no_undefined_version,
            aux_hash,
            wrap,
            defsyms,
            defsym_aliases,
            bsymbolic,
            undefined,
            require_defined,
            exclude_libs,
            undefined_glob,
        },
        diagnostics: DiagnosticsArgs {
            warn_execstack,
            warn_execstack_explicit,
            error_execstack,
            warn_textrel,
            warn_common,
            warn_rwx_segments,
            warn_rwx_explicit,
            error_rwx_segments,
            print_archive_stats,
            why_extract,
            print_symbol_counts,
            gdb_index,
            debug_names,
            separate_debug_file,
            print_map,
            why_live,
            error_limit,
            save_temps,
            print_symbol_order,
            trace_symbols,
            cref,
            print_dependencies,
        },
        script: ScriptArgs {
            startup: None,
            script_sections: script_sections.map(std::sync::Arc::new),
            script_targets,
            force_group_allocation,
            defsyms_only,
            search_dirs,
            replaces_default_script,
        },
        optimization: OptimizationArgs {
            android_relr_tags,
            memtag_mode,
            memtag_heap,
            memtag_stack,
            execute_only,
            balanced_order,
            call_graph_profile_sort,
            call_graph_order,
            remap_inputs,
            unique_orphans,
            relax,
            relax_gp,
            branch_to_branch: branch_to_branch.unwrap_or(opt_level.is_some_and(|level| level >= 2)),
            optimize_bb_jumps,
            fix_cortex_a53_843419,
            fix_cortex_a53_843419_adr,
            arm,
            fix_cortex_a53_835769,
            big_endian,
            arm_be8,
            emulation_big_endian,
            oformat,
            print_memory_usage,
            emit_relocs,
            check_sections,
        },
    }
}

fn finish_parse<'arg>(
    diagnostics: &Diagnostics,
    mut state: ParseState<'arg>,
    pe_gnu: bool,
) -> Result<Args<'arg>> {
    if state.macho.ld64_syntax && state.diagnostics.save_temps {
        bail!(
            "option -save-temps is not supported by bald: Mach-O LTO keeps no intermediate files"
        );
    }
    let warn = |warning: &str| diagnostics.warn(format_args!("{warning}"));
    bald_args_pe_compat::mingw_guard(&mut state.pe, warn);
    let bp = &state.optimization.balanced_order;
    if (bp.startup || bp.startup_compression) && bp.traces.is_none() {
        bail!("startup section ordering requires --irpgo-profile");
    }
    if bp.enabled() && !state.optimization.call_graph_order.is_empty() {
        bail!("balanced section ordering is incompatible with --call-graph-ordering-file");
    }
    if !state.input_stack.is_empty() {
        bail!("--push-state has no matching --pop-state");
    }
    // The kept records would name symbols the stripped table no longer has.
    if state.optimization.emit_relocs && state.common.strip_all && !state.common.relocatable {
        bail!("--strip-all and --emit-relocs may not be used together");
    }
    state.elf_link.keep_shared_unresolved(&state.common);
    let FinalizedPaths {
        auxiliary_files: aux_files,
        separate_debug_file,
        time_trace,
    } = finalize_state(diagnostics, &mut state)?;
    state.finish_map_file(pe_gnu);
    let ParseState {
        relink_ignored_args,
        input,
        common,
        elf_layout,
        elf_link,
        elf_dynamic,
        diagnostics,
        macho,
        script,
        mut pe,
        mut optimization,
        input_stack: _,
    } = state;
    optimization.opt_level = Some(macho.optimize);
    let InputState {
        inputs,
        lib_dirs,
        as_needed: _,
        copy_needed: _,
        whole_archive: _,
        link_static: _,
        binary_format: _,
        lazy_objects: _,
        in_group: _,
        groups: _,
        lld_in_lib: _,
        lld_in_group: _,
        lld_bracket_error,
        lld_options,
        default_dirlist: _,
    } = input;

    let no_section_headers = elf_link.z.no_section_headers;
    let allow_multiple_def = elf_link.z.allow_multiple_def;
    let aux_hash = common.aux_hash;
    let output_kind = OutputKind::resolve(common.shared, elf_layout.pie, common.relocatable)
        .ok_or_else(|| anyhow::anyhow!("-r cannot be combined with -shared or -pie"))?;
    let common = build_common_args(
        inputs,
        lib_dirs,
        common,
        aux_files,
        time_trace,
        no_section_headers,
        allow_multiple_def,
    );
    let (gcc_plugin, llvm_options) = (elf_link.plugin.is_some(), &common.llvm_options);
    let plugin_opts = &elf_link.plugin_opts;
    bald_args_pe_compat::mingw_lto(gcc_plugin, pe_gnu, plugin_opts, llvm_options, &mut pe)?;
    pe.excluded_libraries = elf_dynamic.exclude_libs.clone();
    pe.call_graph_profile_sort = optimization.call_graph_profile_sort.enabled();
    pe.call_graph_order = optimization.call_graph_order.clone();
    let elf = build_elf_args(
        ElfBuildStates {
            layout: elf_layout,
            link: elf_link,
            dynamic: elf_dynamic,
            diagnostics,
            script,
            optimization,
        },
        output_kind,
        separate_debug_file,
        aux_hash,
    );
    let mut elf = elf;
    elf.linking.lld_bracket_error = lld_bracket_error;
    elf.linking.lld_options = lld_options;
    if elf.linking.cmse_implib {
        elf.linking.out_implib = pe.out_implib.clone();
    }
    Ok(Args {
        relink_ignored_args,
        common,
        macho,
        pe,
        elf,
    })
}

/// Whether `program` was run as ld.lld (or a versioned `ld.lld-18`), with
/// or without Windows' `.exe`, which lld drops in any case before reading
/// its name. (`file_stem` would leave `ld` of `ld.lld`.)
pub fn names_ld_lld(program: &std::ffi::OsStr) -> bool {
    let Some(name) = std::path::Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
    else {
        return false;
    };
    let name = match name.len().checked_sub(4) {
        Some(stem) if name.is_char_boundary(stem) && name[stem..].eq_ignore_ascii_case(".exe") => {
            &name[..stem]
        }
        _ => name,
    };
    name == "ld.lld" || name.starts_with("ld.lld-")
}

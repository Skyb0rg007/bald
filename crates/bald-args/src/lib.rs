//! Command-line argument parsing.
//!
//! We accept the subset of GNU ld's interface that Bald implements or whose
//! requested behavior is already an invariant. Output- or diagnostic-changing
//! options are rejected explicitly instead of being silently consumed.

mod joined;
mod lto;
use bald_args_pe_options::pe;

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
use std::ops::ControlFlow;
use std::path::PathBuf;

use bald_args_common::{CommonArgs, Input, InputKind};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{
    Bsymbolic, DiagnosticsArgs, DynamicArgs, ElfArgs, LayoutArgs, LinkingArgs, OptimizationArgs,
    OrphanHandling, OutputKind, ScriptArgs,
};
use bald_args_types::Args;

use bald_args_state::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputState,
    OptimizationState, ParseAction, ParseState, PrintRequest, ScriptState,
};
use bald_args_values::{HELP, canonical_option, expand_sysroot_path};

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
    parse_with_diagnostics_inner(diagnostics, argv).with_kind(ErrorKind::InvalidInvocation)
}

fn parse_with_diagnostics_inner<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &Diagnostics,
    mut argv: I,
) -> Result<ParseOutcome<'arg>> {
    match parse_options(diagnostics, &mut joined::JoinedValues::new(&mut argv))? {
        ControlFlow::Continue(state) => finish_parse(diagnostics, state).map(ControlFlow::Continue),
        ControlFlow::Break(request) => Ok(ControlFlow::Break(print_text(request))),
    }
}

type OptionsOutcome<'arg> = ControlFlow<PrintRequest, ParseState<'arg>>;

fn parse_options<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &Diagnostics,
    argv: &mut joined::JoinedValues<'_, 'arg, I>,
) -> Result<OptionsOutcome<'arg>> {
    let mut state = ParseState::default();
    let mut native_subsystem = false;
    let mut explicit_os_version = false;
    let mut explicit_ref = false;
    let mut explicit_icf = false;

    while let Some(arg) = argv.next() {
        // Neither '-' nor '/' (PE's slash options): only an input file. Take
        // it before the checks below, which every object would otherwise walk.
        if !arg.starts_with(['-', '/']) {
            state.input.push_file(arg);
            continue;
        }
        let arg = if arg.starts_with('-') {
            argv.split(arg)
        } else {
            arg
        };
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
        // ld's styles all name a demangler; only `none` turns it off.
        if arg == "--demangle" || arg == "--no-demangle" || arg.starts_with("--demangle=") {
            diagnostics.set_demangle(arg != "--no-demangle" && arg != "--demangle=none");
            continue;
        }
        if lto::handle(arg, argv, &mut state)? {
            continue;
        }
        if pe::handle(arg, &mut state)? {
            let key = arg[1..].split(':').next().unwrap_or("");
            native_subsystem |= key.eq_ignore_ascii_case("subsystem");
            explicit_os_version |= key.eq_ignore_ascii_case("osversion");
            continue;
        }
        if let Some(options) = strip_prefix_ignore_case(arg, "/opt:")
            .or_else(|| strip_prefix_ignore_case(arg, "-opt:"))
        {
            for option in options.split(',') {
                if option.eq_ignore_ascii_case("ref") {
                    state.elf_layout.gc_sections = true;
                    explicit_ref = true;
                } else if option.eq_ignore_ascii_case("noref") {
                    state.elf_layout.gc_sections = false;
                    explicit_ref = true;
                } else if option.eq_ignore_ascii_case("icf") {
                    state.common.icf = bald_args_common::IcfArg::All;
                    explicit_icf = true;
                } else if option.eq_ignore_ascii_case("safeicf") {
                    state.common.icf = bald_args_common::IcfArg::Safe;
                    explicit_icf = true;
                } else if option.eq_ignore_ascii_case("noicf") {
                    state.common.icf = Default::default();
                    explicit_icf = true;
                } else if option.eq_ignore_ascii_case("nolldtailmerge") {
                    // PE string tail merging is disabled.
                } else if let Some(level) = option.to_ascii_lowercase().strip_prefix("lldlto=") {
                    lto::handle(
                        &format!("--lto-O{level}"),
                        &mut std::iter::empty(),
                        &mut state,
                    )?;
                } else {
                    bail!(
                        "/OPT:{option} is not implemented for PE/COFF; supported values are REF, NOREF, ICF, SAFEICF, NOICF"
                    );
                }
            }
            continue;
        }
        // Keep slash-form recognition narrow so ordinary absolute Unix paths
        // such as `/tmp/input.obj` remain input filenames.
        if let Some(value) = strip_prefix_ignore_case(arg, "/export:") {
            if value.is_empty() {
                bail!("/EXPORT: requires an export specification");
            }
            state.pe.exports.push(value.to_string());
            continue;
        }
        if let Some(value) = strip_prefix_ignore_case(arg, "/def:") {
            if value.is_empty() {
                bail!("/DEF: requires a module-definition path");
            }
            state.pe.definitions.push(PathBuf::from(value));
            state.input.inputs.push(Input {
                kind: InputKind::File(value.into()),
                direct: false,
                as_needed: state.input.as_needed,
                weak: false,
                whole_archive: state.input.whole_archive,
                link_static: state.input.link_static,
                binary: state.input.binary_format,
                lazy: state.input.lazy_objects,
            });
            continue;
        }
        // Any other slash form is an absolute path.
        if !arg.starts_with('-') {
            state.input.push_file(arg);
            continue;
        }
        // One dash or two: the same option either way.
        let canonical = canonical_option(arg);
        let arg = canonical.as_deref().unwrap_or(arg);
        explicit_os_version |= matches!(
            arg.split('=').next(),
            Some("--major-os-version" | "--minor-os-version")
        );
        explicit_ref |= matches!(arg, "--gc-sections" | "--no-gc-sections");
        explicit_icf |= arg.starts_with("--icf");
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
    if native_subsystem && !explicit_os_version {
        state.pe.os_version = state.pe.subsystem_version;
    }
    anyhow::ensure!(
        !(state.pe.fixed && state.pe.dynamic_base == Some(true)),
        "/FIXED must not be specified with /DYNAMICBASE"
    );
    if state.pe.profile {
        if !explicit_ref {
            state.elf_layout.gc_sections = true;
        }
        if !explicit_icf {
            state.common.icf = Default::default();
        }
    }
    if state.pe.debug && state.pe.pdb.is_none() {
        state.pe.pdb = Some(state.common.output.with_extension("pdb"));
    }
    // lld-link: a map without a file name goes beside the output, as `.map`.
    for map in [&mut state.pe.lld_map, &mut state.pe.map]
        .into_iter()
        .flatten()
    {
        if map.as_os_str().is_empty() {
            *map = state.common.output.with_extension("map");
        }
    }
    Ok(ControlFlow::Continue(state))
}

/// `arg` without `prefix`, compared ASCII-case-insensitively.
fn strip_prefix_ignore_case<'a>(arg: &'a str, prefix: &str) -> Option<&'a str> {
    arg.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &arg[prefix.len()..])
}

fn print_text(request: PrintRequest) -> String {
    let text = match request {
        PrintRequest::Help => HELP.to_string(),
        PrintRequest::Version => format!("bald {}", env!("CARGO_PKG_VERSION")),
        PrintRequest::TargetHelp => "bald: no target-specific options; see --help".to_string(),
        PrintRequest::OutputFormat => if cfg!(target_arch = "aarch64") {
            "elf64-littleaarch64"
        } else if cfg!(target_arch = "riscv64") {
            "elf64-littleriscv"
        } else {
            "elf64-x86-64"
        }
        .to_string(),
        PrintRequest::Sysroot(path) => path.display().to_string(),
    };
    format!("{text}\n")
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
        state.input.inputs.insert(
            0,
            Input {
                kind: InputKind::File(file.into()),
                direct: false,
                as_needed: false,
                weak: false,
                whole_archive: false,
                link_static: false,
                binary: false,
                lazy: false,
            },
        );
    }
    if state.common.output == *"a.out"
        && let Some(output) = state.script.output_from_script.take()
    {
        state.common.output = PathBuf::from(output);
    }
    if let (Some(size), Some(sections)) = (
        state.elf_link.z.common_page_size,
        state.script.script_sections.as_mut(),
    ) {
        sections.set_common_page_size(size);
    }
    match (
        state.elf_link.orphan_handling,
        state.script.script_sections.as_mut(),
    ) {
        (OrphanHandling::Place, _) => {}
        (mode, Some(sections)) if sections.insert().is_none() => {
            if mode == OrphanHandling::Discard {
                sections.set_discard_orphans();
            }
        }
        _ => diagnostics.warn(format_args!(
            "--orphan-handling has nothing to act on without a SECTIONS script"
        )),
    }
    if !state.common.entry_explicit
        && let Some(entry) = state.script.script_entry.take()
    {
        state.common.entry = entry;
    }
    if state.elf_link.default_symver {
        match &state.common.soname {
            Some(name) => state
                .elf_dynamic
                .version_text
                .push(format!("{name} {{ global: *; }};")),
            None => bail!("--default-symver needs a -soname to take the version name from"),
        }
    }
    if !state.elf_dynamic.version_text.is_empty() {
        state.elf_dynamic.version_script = Some(
            bald_version_script::VersionScript::parse(&state.elf_dynamic.version_text.join("\n"))
                .context("version script")?,
        );
    }
    if state.input.inputs.is_empty() {
        bail!("no input files");
    }
    if state.elf_link.inhibit_common && !state.common.shared {
        bail!("--no-define-common may not be used without -shared");
    }
    for directory in &mut state.input.lib_dirs {
        *directory = expand_sysroot_path(directory, state.elf_link.sysroot.as_deref());
    }
    // --chroot: an output named by absolute path is written under the root
    // too, as mold writes it; relative names stay in the working directory.
    bald_chroot::rebase(&mut state.common.output);
    for path in [
        &mut state.common.map_file,
        &mut state.common.dependency_file,
        &mut state.diagnostics.separate_debug_file,
    ]
    .into_iter()
    .flatten()
    {
        bald_chroot::rebase(path);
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
        entry,
        strip_all,
        strip_debug,
        discard_locals,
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
        relocatable,
    } = state;
    CommonArgs {
        inputs,
        lib_dirs: library_dirs,
        output,
        entry,
        entry_explicit,
        strip_all: strip_all || no_section_headers,
        strip_debug,
        discard_locals,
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
        pie: _,
        build_id,
        package_metadata,
        magic,
        unique,
        section_order,
        compress_rules,
        symbol_order,
        warn_symbol_ordering,
        print_icf_sections,
        keep_unique,
        spare_program_headers,
        rosegment,
        eh_frame_hdr,
        hash_style,
        compress_debug,
        section_start,
        content,
        mut control,
    } = layout;
    let ElfLinkState {
        retain_symbols,
        undef_action,
        allow_shlib_undefined,
        just_symbols,
        z,
        print_gc_sections,
        orphan_handling,
        verbose,
        gc_keep_exported,
        ignore_unresolved,
        export_dynamic,
        sysroot,
        spare_dynamic_tags,
        unresolved,
        fini,
        incremental,
        force_common,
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
        bsymbolic,
        undefined,
        require_defined,
        exclude_libs,
        undefined_glob,
    } = dynamic;
    let DiagnosticsState {
        warn_execstack,
        error_execstack,
        warn_textrel,
        warn_common,
        warn_rwx_segments,
        error_rwx_segments,
        print_archive_stats,
        why_extract,
        print_symbol_counts,
        gdb_index,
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
    } = script;
    let OptimizationState {
        unique_orphans,
        relax,
        relax_gp,
        branch_to_branch,
        opt_level,
        optimize_bb_jumps,
        fix_cortex_a53_843419,
        fix_cortex_a53_835769,
        big_endian,
        arm_be8,
        emulation_big_endian,
        remap_inputs,
        android_relr_tags,
        memtag_mode,
        memtag_heap,
        memtag_stack,
        execute_only,
        balanced_order,
        call_graph_profile_sort,
        call_graph_order,
        oformat_binary,
        print_memory_usage,
        check_sections,
        emit_relocs,
    } = optimization;
    control.keep_text_section_prefix = z.keep_text_section_prefix;
    control.separate_code = z.separate_code;
    // --section-order lays out an image with no page-aligned RELRO region to
    // protect, so it turns RELRO off unless -z relro/norelro said otherwise.
    let relro = z.relro && (control.section_order.is_empty() || z.relro_explicit);
    ElfArgs {
        output_kind,
        layout: LayoutArgs {
            gc_sections,
            dynamic_linker,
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
            warn_symbol_ordering,
            print_icf_sections,
            keep_unique,
            spare_program_headers,
            rosegment,
            magic,
            package_metadata,
            build_id,
            relro,
            eh_frame_hdr,
            now: z.now,
            pack_relative_relocs: z.pack_relative_relocs,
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
            orphan_handling,
            print_gc_sections,
            z_flags: z.flags,
            just_symbols,
            allow_shlib_undefined,
            retain_symbols,
            sysroot,
            export_dynamic,
            no_undefined: z.no_undefined,
            spare_dynamic_tags,
            unresolved,
            fini,
            incremental,
            force_common,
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
            error_execstack,
            warn_textrel,
            warn_common,
            warn_rwx_segments,
            error_rwx_segments,
            print_archive_stats,
            why_extract,
            print_symbol_counts,
            gdb_index,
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
            script_sections: script_sections.map(std::sync::Arc::new),
            script_targets,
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
            fix_cortex_a53_835769,
            big_endian,
            arm_be8,
            emulation_big_endian,
            oformat_binary,
            print_memory_usage,
            emit_relocs,
            check_sections,
        },
    }
}

fn finish_parse<'arg>(
    diagnostics: &Diagnostics,
    mut state: ParseState<'arg>,
) -> Result<Args<'arg>> {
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
    let FinalizedPaths {
        auxiliary_files: aux_files,
        separate_debug_file,
        time_trace,
    } = finalize_state(diagnostics, &mut state)?;
    let ParseState {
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
    optimization.opt_level = optimization.opt_level.or(Some(macho.optimize));
    let InputState {
        inputs,
        lib_dirs,
        as_needed: _,
        whole_archive: _,
        link_static: _,
        binary_format: _,
        lazy_objects: _,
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
    pe.excluded_libraries = elf_dynamic.exclude_libs.clone();
    pe.call_graph_profile_sort = optimization.call_graph_profile_sort;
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
    Ok(Args {
        common,
        macho,
        pe,
        elf,
    })
}

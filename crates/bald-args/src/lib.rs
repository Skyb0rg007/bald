//! Command-line argument parsing.
mod pe_lld;
use anyhow::{Context, Result, bail};
use bald_args_build_elf::{ElfBuildStates, build_elf_args};
use bald_args_common::{CommonArgs, Input, InputKind};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{OrphanHandling, OutputKind, SectionOrder};
use bald_args_pe_options::slash;
use bald_args_spelling::{canonical_option, names_ld_lld, names_lld_link_or_ld64};
use bald_args_state::{CommonState, InputState, ParseAction, ParseState, PrintRequest};
use bald_args_types::Args;
use bald_args_values::{expand_sysroot_path, print_text};
use bald_error::{ErrorKind, ResultExt as _};
use std::ops::ControlFlow;
use std::path::PathBuf;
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
    // `--chroot` applies to every parser read, wherever the option appears.
    let mut argv: Vec<&'arg str> = argv.collect();
    let native_argv = bald_native_argv::Parse::prepare(&mut argv);
    let chroot = bald_chroot::prescan(argv.iter().copied());
    let pe_gnu = bald_args_pe_gnu::emulation(program, &argv);
    let lld = program.is_some_and(names_ld_lld);
    // All LLD-named frontends expose their compatibility level to build tools.
    let lld_version = lld || program.is_some_and(names_lld_link_or_ld64);
    let mut argv = argv.into_iter();
    match parse_options(
        diagnostics,
        (chroot, pe_gnu, slash::Flags::for_program(program), lld),
        native_argv,
        &mut bald_args_spelling::JoinedValues::new(&mut argv, lld),
    )? {
        ControlFlow::Continue(mut state) => {
            state
                .input
                .native_argv
                .finish()
                .map_err(anyhow::Error::msg)?;
            if state.common.print_version {
                if state.input.inputs.is_empty() {
                    return Ok(ControlFlow::Break(bald_args_gnu_defaults::version(
                        lld_version,
                    )));
                }
                use std::io::Write as _;
                let _ = write!(
                    std::io::stdout(),
                    "{}",
                    bald_args_gnu_defaults::version(lld_version)
                );
            }
            if !pe_gnu
                && !state.macho.ld64_syntax
                && !state.pe.lld_link
                && state.optimization.emulation.is_none()
                && state.optimization.emulation_error.is_none()
            {
                let name = (!lld)
                    .then(|| std::env::var("LDEMULATION").ok())
                    .flatten()
                    .or_else(|| bald_args_gnu_defaults::program_emulation(program));
                if let Some(name) = name {
                    state.optimization.emulation =
                        bald_args_values::check_emulation(&name)?.map(|arch| {
                            bald_args_gnu_defaults::implicit_byte_order(
                                arch,
                                state.optimization.big_endian,
                            )
                        });
                    state.optimization.osabi = name.ends_with("_fbsd").then_some(9);
                    state.optimization.arm.bare_metal =
                        matches!(name.as_str(), "armelf" | "armelfb");
                }
            }
            if pe_gnu && state.pe.machine.is_none() {
                state.pe.machine = bald_args_pe_gnu::program_machine(program);
            }
            if let Some(error) = &state.optimization.emulation_error {
                bail!("{error}");
            }
            if state.input.default_dirlist.is_some() {
                state.common.information.no_standard_libraries = true;
            }
            state.finish_options().map_err(anyhow::Error::msg)?;
            if let Some(arch) = state.optimization.emulation {
                state.common.aux_hash ^= (arch as u64).wrapping_add(1).rotate_left(29)
                    ^ u64::from(state.optimization.osabi.unwrap_or(0)).rotate_left(41);
            }
            if let Some(text) = finish_information(&mut state, pe_gnu) {
                return Ok(ControlFlow::Break(text));
            }
            let mut args = finish_parse(diagnostics, state, pe_gnu)?;
            if lld {
                args.elf.dynamic.lld_binding_defaults();
            }
            if let Some(script) = &mut args.elf.dynamic.version_script {
                script.lld = lld;
            }
            Ok(ControlFlow::Continue(args))
        }
        ControlFlow::Break(PrintRequest::Version) => Ok(ControlFlow::Break(
            bald_args_gnu_defaults::version(lld_version),
        )),
        ControlFlow::Break(request) => Ok(ControlFlow::Break(print_text(request))),
    }
}

type OptionsOutcome<'arg> = ControlFlow<PrintRequest, ParseState<'arg>>;
fn parse_options<'arg, I: Iterator<Item = &'arg str> + Clone>(
    diagnostics: &Diagnostics,
    (chroot, pe_gnu, mut pe_flags, lld): (Option<PathBuf>, bool, slash::Flags, bool),
    native_argv: bald_native_argv::Parse,
    argv: &mut bald_args_spelling::JoinedValues<'_, 'arg, I>,
) -> Result<OptionsOutcome<'arg>> {
    let mut state = ParseState::default();
    state.common.chroot = chroot;
    state.input.native_argv = native_argv;
    state.set_lld(lld, argv.lld_library_dirs());
    let mut empty_input = false;
    while let Some(arg) = argv.next() {
        if state.input.native_argv.active() && bald_args_native::handle(&mut state, arg)? {
            continue;
        }
        if arg.is_empty() {
            if lld {
                continue;
            }
            empty_input = true;
        }
        // Relative files and nested absolute paths cannot be options. Avoid
        // PE option dispatch and lowercasing for ordinary absolute inputs.
        if !arg.starts_with(['-', '/']) || slash::is_nested_absolute_path(arg) {
            state.input.push_file(arg);
            continue;
        }
        // Record token identity after operands/`--`: text alone cannot classify a switch.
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
        if pe_gnu && lld && pe_lld::handle(arg, original_arg)? {
            continue;
        }
        if let Some((name, _)) = bald_args_spelling::targets::option(arg) {
            state.elf_link.target_options.push(name);
        }
        if let Some(name) = bald_args_spelling::targets::negative_option(arg) {
            state.elf_link.target_options.retain(|&item| item != name);
        }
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
        if matches!(arg, "-soname" | "--soname" | "-h")
            || arg.starts_with("-soname=")
            || arg.starts_with("--soname=")
        {
            let name = match arg.split_once('=') {
                Some((_, name)) => name,
                None => bald_args_values::required_value(argv, arg)?,
            };
            if name.is_empty() && !lld {
                diagnostics.warn(format_args!("SONAME must not be empty string; ignored"));
            } else {
                state.common.soname = (!name.is_empty()).then(|| name.to_owned());
            }
            continue;
        }
        if bald_args_lto::handle(arg, argv, &mut state, pe_gnu)? {
            state.pe.lld_link |= arg.starts_with('/');
            continue;
        }
        if arg.eq_ignore_ascii_case("-lldmingw") || arg.eq_ignore_ascii_case("/lldmingw") {
            (state.pe.lld_link, state.pe.lld_mingw, state.pe.auto_import) = (true, true, true);
            state.pe.stdcall.mingw = true;
            continue;
        }
        if let Some(options) =
            bald_args_pe_compat::mingw_option(arg, pe_gnu, || argv.next(), &mut state.pe)?
        {
            pe_flags.gnu_option(arg);
            for option in options.into_iter().map(|o| &*Box::leak(o.into_boxed_str())) {
                if !slash::handle(option, &mut state, diagnostics, &mut pe_flags)? {
                    slash::check_input(option)?;
                    state.input.push_file(option);
                }
            }
            continue;
        }
        if !lld && slash::handle(original_arg, &mut state, diagnostics, &mut pe_flags)? {
            continue;
        }
        if !arg.starts_with('-') {
            if !lld {
                slash::check_input(arg)?;
            }
            state.input.push_file(original_arg);
            continue;
        }
        if !lld
            && !state.macho.ld64_syntax
            && (!original_arg.starts_with("--") || pe_gnu)
            && original_arg.len() > 2
            && let Some(expanded) = bald_args_spelling::gnu_abbreviation_with(
                original_arg,
                if pe_gnu {
                    bald_args_pe_gnu::LONG_OPTIONS
                } else {
                    &[]
                },
            )
            .map_err(anyhow::Error::msg)?
        {
            argv.prepend(Box::leak(expanded.into_boxed_str()));
            continue;
        }
        let long = pe_gnu.then(|| bald_args_pe_gnu::long_option(arg)).flatten();
        let arg = long.as_deref().unwrap_or(arg);
        pe_flags.gnu_option(arg);
        if lld
            && !pe_gnu
            && matches!(
                arg.split('=').next().unwrap_or(arg),
                "--dynamic-list-data"
                    | "--dynamic-list-cpp-new"
                    | "--copy-dt-needed-entries"
                    | "--add-needed"
                    | "--enable-linker-version"
                    | "--ld-generated-unwind-info"
                    | "--no-ld-generated-unwind-info"
                    | "--reduce-memory-overheads"
                    | "--no-warn-rwx-segments"
                    | "--warn-rwx-segments"
                    | "--no-error-rwx-segments"
                    | "--error-execstack"
                    | "--no-warn-execstack"
                    | "--no-print-map-discarded"
                    | "-Bgroup"
                    | "--accept-unknown-input-arch"
                    | "--warn-constructors"
                    | "--require-defined"
                    | "--fix-cortex-a53-835769"
                    | "-Ur"
            )
        {
            bail!("unknown argument: {original_arg}");
        }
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
                pe_gnu,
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
        let result = bald_args_parse_c::handle(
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
        );
        if let Err(error) = result {
            if !lld
                && !pe_gnu
                && !state.macho.ld64_syntax
                && error.to_string().starts_with("unknown flag:")
                && let Some(expanded) = bald_args_spelling::gnu_abbreviation(original_arg)
                    .map_err(anyhow::Error::msg)?
            {
                argv.prepend(Box::leak(expanded.into_boxed_str()));
                continue;
            }
            return Err(error);
        }
    }
    anyhow::ensure!(
        !(lld && state.common.shared && state.elf_layout.pie),
        "-shared and -pie may not be used together"
    );
    slash::finish(&mut state, pe_flags)?;
    if empty_input && state.pe.lld_link {
        state.input.inputs.retain(|input| {
            !matches!(&input.kind,
            InputKind::File(path) if input.direct && path.is_empty())
        });
    }
    Ok(ControlFlow::Continue(state))
}

struct FinalizedPaths {
    auxiliary_files: Vec<PathBuf>,
    separate_debug_file: Option<PathBuf>,
    time_trace: Option<PathBuf>,
}

fn finalize_state(diagnostics: &Diagnostics, state: &mut ParseState<'_>) -> Result<FinalizedPaths> {
    bald_args_lto::validate_thread_jobs(state)?;
    if let Some(error) = state.elf_layout.build_id_error.take() {
        return Err(error);
    }
    bald_args_startup::prepend(state);
    if !state.common.output_explicit
        && let Some(output) = state.script.output_from_script.take()
    {
        state.common.output = output;
        state.common.output_explicit = true;
    }
    let dynamic = &mut state.elf_dynamic;
    bald_args_defsym_order::implicit::snapshot(&state.script.script_sections, dynamic);
    let ordered_defsyms_only = bald_args_script::ordered_defsym_assignments(
        &mut state.script.script_sections,
        dynamic,
        state.common.relocatable,
        state.common.lld,
    )?;
    state.script.defsyms_only = bald_args_script::add_defsym_assignments(
        &mut state.script.script_sections,
        &dynamic.defsym_exprs,
        &mut dynamic.defsyms,
        &mut dynamic.defsym_aliases,
        state.common.relocatable,
        state.common.lld,
    )? || ordered_defsyms_only;
    let mut sections = state.script.script_sections.as_mut();
    if let Some(script) = sections.as_deref_mut() {
        script.lld = state.common.lld;
    }
    bald_script_wrap::rename_references(sections, &mut dynamic.defsym_aliases, &dynamic.wrap);
    if let (Some(size), Some(sections)) = (
        state.elf_link.z.flags.common_page_size,
        state.script.script_sections.as_mut(),
    ) {
        sections.set_common_page_size(size);
    }
    bald_args_script::apply_address_overrides(state);
    if state.elf_layout.build_id_ignored {
        diagnostics.warn(format_args!("unrecognized --build-id style ignored"));
    }
    (state.script.warnings.drain(..)).for_each(|w| diagnostics.warn(format_args!("{w}")));
    (state.optimization.memtag).settle(|w| diagnostics.warn(format_args!("{w}")));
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
    bald_args_script::load_script_named_files(state)?;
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
    if state.common.lld && state.elf_link.orphan_handling == OrphanHandling::Discard {
        bail!("unknown --orphan-handling mode: discard");
    }
    state.finish_output_format()?;
    if state.common.relocatable {
        // A partial link cannot consume a shared library, even after -Bdynamic.
        for input in &mut state.input.inputs {
            input.link_static = true;
        }
    }
    // A replacing script controls .eh_frame_hdr placement, as in GNU ld.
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
            bald_version_script::VersionScript::parse_bytes_with(
                &state.elf_dynamic.version_text.join(b"\n".as_slice()),
                state.common.lld,
            )
            .context("version script")?,
        );
    }
    if state.elf_link.default_symver {
        let output = &state.common.output;
        let name = state.common.soname.clone().unwrap_or_else(|| {
            let base = output.file_name().unwrap_or(output.as_os_str());
            base.to_string_lossy().into_owned()
        });
        let script = state.elf_dynamic.version_script.take().unwrap_or_default();
        state.elf_dynamic.version_script = Some(script.with_default_version(&name));
    }
    if state.input.inputs.is_empty()
        && state.elf_link.just_symbols.is_empty()
        && !(state.macho.filelist_given && state.macho.ld64_syntax)
    {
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
    let root = state.common.chroot.clone();
    bald_chroot::rebase(root.as_deref(), &mut state.common.output);
    for path in [
        &mut state.common.map_file,
        &mut state.common.dependency_file,
        &mut state.elf_link.print_gc_sections_file,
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
        invalid_thread_jobs: _,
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
        entry_native,
        relocatable,
        chroot,
        print_version: _,
        shared_seen: _,
        lld: _,
        information: _,
        relocatable_seen: _,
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
        entry_native,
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
    // The kept records would name symbols the stripped table no longer has.
    if state.common.lld
        && state.optimization.emit_relocs
        && state.common.strip_all
        && !state.common.relocatable
    {
        bail!("--strip-all and --emit-relocs may not be used together");
    }
    state.elf_link.keep_shared_unresolved(&state.common);
    let FinalizedPaths {
        auxiliary_files: aux_files,
        separate_debug_file,
        time_trace,
    } = finalize_state(diagnostics, &mut state)?;
    state.finish_map_file(pe_gnu);
    let standard_library_dirs =
        !state.common.information.no_standard_libraries && !state.common.lld && !pe_gnu;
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
        native_argv: _,
        inputs,
        lib_dirs,
        as_needed: _,
        copy_needed: _,
        whole_archive: _,
        link_static,
        binary_format: _,
        lazy_objects: _,
        in_group: _,
        group_depth: _,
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
        standard_library_dirs,
        link_static,
    );
    let mut elf = elf;
    elf.linking.lld_bracket_error = lld_bracket_error;
    elf.linking.lld_options = lld_options;
    if elf.linking.in_implib.is_some() && !elf.linking.cmse_implib {
        bail!("--in-implib may not be used without --cmse-implib");
    }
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

fn finish_information(state: &mut ParseState<'_>, pe_gnu: bool) -> Option<String> {
    if !state.common.information.print_output_format && !state.elf_link.verbose {
        return None;
    }
    let arch = state
        .optimization
        .emulation
        .unwrap_or_else(bald_args_gnu_defaults::host);
    let format = state
        .common
        .information
        .output_format
        .as_deref()
        .unwrap_or_else(|| {
            if pe_gnu {
                match (state.pe.machine.unwrap_or(0x8664), state.common.relocatable) {
                    (0x14c, false) => "pei-i386",
                    (0x14c, true) => "pe-i386",
                    (0xaa64, false) => "pei-aarch64-little",
                    (0xaa64, true) => "pe-aarch64-little",
                    (_, false) => "pei-x86-64",
                    (_, true) => "pe-x86-64",
                }
            } else {
                bald_script_targets::canonical_format(arch)
            }
        });
    if state.common.information.print_output_format {
        return Some(format!("{format}\n"));
    }
    if state.elf_link.verbose
        && !state.common.lld
        && !pe_gnu
        && !state.pe.lld_link
        && !state.macho.ld64_syntax
    {
        let dirs = if state.common.information.no_standard_libraries {
            Vec::new()
        } else {
            bald_args_gnu_defaults::search_dirs(arch)
        };
        if state.elf_link.verbose {
            let text = bald_args_gnu_defaults::verbose(
                format,
                state.common.image_base.unwrap_or_else(|| {
                    if state.common.shared || state.elf_layout.pie {
                        0
                    } else {
                        arch.default_image_base()
                    }
                }),
                &dirs,
            );
            if state.input.inputs.is_empty() {
                return Some(text);
            }
            use std::io::Write as _;
            let _ = std::io::stdout().write_all(text.as_bytes());
        }
    }
    None
}

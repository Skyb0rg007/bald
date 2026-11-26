mod remap;
use anyhow::{Result, bail};
use bald_args_build_elf::{ElfBuildStates, build_elf_args};
use bald_args_common::{CommonArgs, Input};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{OrphanHandling, OutputKind, SectionOrder};
use bald_args_pe_options::slash;
use bald_args_spelling::{names_ld_lld, names_lld_link_or_ld64};
use bald_args_state::{CommonState, InputState, ParseState, PrintRequest};
use bald_args_types::Args;
use bald_args_values::{expand_sysroot_path, print_text};
use bald_error::implementation::anyhow_context as context_error_literal;
use bald_error::{ErrorKind, ResultExt as _};
use std::ops::ControlFlow;
use std::path::PathBuf;
pub type ParseOutcome<'arg> = ControlFlow<String, Args<'arg>>;
pub fn parse<'arg, I: Iterator<Item = &'arg str>>(argv: I) -> bald_error::Result<ParseOutcome<'arg>> {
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
    parse_with_diagnostics_inner(diagnostics, argv, program, true).with_kind(ErrorKind::InvalidInvocation)
}

/// A link's parse: [`parse_with_diagnostics_and_program`], with the program
/// name from the process when not given, and the incremental layout by
/// default only when `default_incremental` (see `bald_env::default_incremental`).
pub fn parse_link<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &Diagnostics,
    argv: I,
    program: Option<&std::ffi::OsStr>,
    default_incremental: bool,
) -> bald_error::Result<ParseOutcome<'arg>> {
    let process = program.is_none().then(|| std::env::args_os().next()).flatten();
    let program = program.or(process.as_deref());
    parse_with_diagnostics_inner(diagnostics, argv, program, default_incremental)
        .with_kind(ErrorKind::InvalidInvocation)
}

fn parse_with_diagnostics_inner<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &Diagnostics,
    argv: I,
    program: Option<&std::ffi::OsStr>,
    default_incremental: bool,
) -> Result<ParseOutcome<'arg>> {
    // `--chroot` applies to every parser read, wherever the option appears.
    let mut argv: Vec<&'arg str> = argv.collect();
    let native_argv = bald_native_argv::Parse::prepare(&mut argv);
    let chroot = bald_chroot::prescan(argv.iter().copied());
    let requested = bald_args_spelling::requested_personality(program, &argv).map_err(anyhow::Error::msg)?;
    bald_args_spelling::strip_personality(&mut argv);
    let pe_gnu = bald_args_pe_gnu::emulation(program, &argv);
    // The program name picks the option grammar; ld.lld's is LLVM's.
    let syntax = program.is_some_and(names_ld_lld);
    let script_remap = if syntax { remap::option_files(&mut argv, chroot.as_deref())? } else { None };
    let driver = bald_driver_options::Driver::for_program(program, pe_gnu, syntax);
    let driver = if driver == bald_driver_options::Driver::Gnu && bald_args_spelling::program::macho_options(&argv) {
        bald_driver_options::Driver::Macho
    } else {
        driver
    };
    // ELF links behave as LLD unless the caller asks for GNU ld; other
    // formats and GNU-style PE keep their own drivers' behaviour.
    let lld = match driver {
        bald_driver_options::Driver::Native | bald_driver_options::Driver::Gnu | bald_driver_options::Driver::Elf => {
            requested.unwrap_or(true)
        }
        bald_driver_options::Driver::Mingw => true,
        bald_driver_options::Driver::GnuPe | bald_driver_options::Driver::Macho | bald_driver_options::Driver::Coff => {
            false
        }
    };
    // All LLD-named frontends expose their compatibility level to build tools.
    let lld_version = syntax || program.is_some_and(names_lld_link_or_ld64);
    if !lld && matches!(driver, bald_driver_options::Driver::Native | bald_driver_options::Driver::Gnu) {
        gnu_emulation_prescan(&argv)?;
    }
    // lld reads its whole command line before warning: a later /WX or
    // --fatal-warnings still makes an option's warning an error.
    let fatal = argv.iter().rev().find_map(|arg| {
        if matches!(driver, bald_driver_options::Driver::Coff) {
            let arg = arg.strip_prefix(['/', '-']).unwrap_or(arg).to_ascii_lowercase();
            (arg == "wx").then_some(true).or((arg == "wx:no").then_some(false))
        } else if lld {
            match arg.trim_start_matches('-') {
                "fatal-warnings" => Some(true),
                "no-fatal-warnings" => Some(false),
                _ => None,
            }
        } else {
            None
        }
    });
    if fatal == Some(true) {
        diagnostics.report_warnings_as_errors();
    }
    let mut argv = argv.into_iter();
    let parsed = bald_args_parser::parse_options(
        diagnostics,
        (chroot, pe_gnu, slash::Flags::for_program(program), lld, driver),
        native_argv,
        script_remap,
        &mut bald_args_spelling::JoinedValues::new(&mut argv, syntax),
    );
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            if driver == bald_driver_options::Driver::Coff
                && argv.as_slice().iter().any(|arg| arg.eq_ignore_ascii_case("--version"))
            {
                return Ok(ControlFlow::Break(bald_args_gnu_defaults::version(true)));
            }
            return Err(error);
        }
    };
    match parsed {
        ControlFlow::Continue(mut state) => {
            state.input.native_argv.finish().map_err(anyhow::Error::msg)?;
            if let Some(error) = &state.optimization.emulation_error {
                bail!("{error}");
            }
            if state.common.print_version {
                if state.macho.ld64_syntax {
                    use std::io::Write as _;
                    let _ = write!(std::io::stderr(), "{}", bald_args_gnu_defaults::version(lld_version));
                } else if state.input.inputs.is_empty() {
                    return Ok(ControlFlow::Break(bald_args_gnu_defaults::version(lld_version)));
                } else {
                    use std::io::Write as _;
                    let _ = write!(std::io::stdout(), "{}", bald_args_gnu_defaults::version(lld_version));
                }
            }
            if !pe_gnu
                && !state.macho.ld64_syntax
                && !state.pe.lld_link
                && state.optimization.emulation.is_none()
                && state.optimization.emulation_error.is_none()
            {
                let name = (!lld)
                    .then(|| bald_env::get_string(bald_env::Var::LdEmulation))
                    .flatten()
                    .or_else(|| bald_args_gnu_defaults::program_emulation(program));
                if let Some(name) = name {
                    state.optimization.emulation_default = bald_env::get(bald_env::Var::LdEmulation).is_none();
                    let name = if lld { name } else { name.strip_prefix("gld").map_or(name.clone(), str::to_owned) };
                    state.optimization.emulation = bald_args_values::check_emulation(&name)?
                        .map(|arch| bald_args_gnu_defaults::implicit_byte_order(arch, state.optimization.big_endian));
                    state.optimization.osabi = name.ends_with("_fbsd").then_some(9);
                    state.optimization.arm.bare_metal =
                        bald_args_spelling::program::bare_metal_emulation(name.as_str());
                }
            }
            if !lld {
                state.optimization.emulation = state
                    .optimization
                    .emulation
                    .map(|arch| bald_args_gnu_defaults::implicit_byte_order(arch, state.optimization.big_endian));
            }
            if pe_gnu && state.pe.machine.is_none() {
                state.pe.machine = bald_args_pe_gnu::program_machine(program);
            }
            match state.common.deferred_print.take() {
                Some(PrintRequest::Version) => {
                    return Ok(ControlFlow::Break(bald_args_gnu_defaults::version(lld_version)));
                }
                Some(request) => return Ok(ControlFlow::Break(print_text(request))),
                None => {}
            }
            if state.input.default_dirlist.is_some() {
                state.common.information.no_standard_libraries = true;
            }
            if pe_gnu {
                bald_args_pe_defaults::gnu::search_paths(&mut state, program);
            }
            state.finish_options().map_err(anyhow::Error::msg)?;
            if let Some(arch) = state.optimization.emulation {
                state.common.aux_hash ^= (arch as u64).wrapping_add(1).rotate_left(29)
                    ^ u64::from(state.optimization.osabi.unwrap_or(0)).rotate_left(41);
            }
            if let Some(text) = finish_information(&mut state, pe_gnu) {
                return Ok(ControlFlow::Break(text));
            }
            let mut args = finish_parse(diagnostics, state, pe_gnu, default_incremental)?;
            if lld {
                args.elf.dynamic.lld_binding_defaults();
                args.elf.linking.ld_lld = true;
                args.elf.layout.control.ld_lld = true;
                args.elf.linking.z_flags.symbols.ld_lld = true;
            }
            if let Some(script) = &mut args.elf.dynamic.version_script {
                script.lld = lld;
            }
            Ok(ControlFlow::Continue(args))
        }
        ControlFlow::Break(PrintRequest::Version) => {
            Ok(ControlFlow::Break(bald_args_gnu_defaults::version(lld_version)))
        }
        ControlFlow::Break(request) => Ok(ControlFlow::Break(print_text(request))),
    }
}

/// GNU ld picks its emulation from `-m` (or LDEMULATION) before it parses
/// anything else (`get_emulation`), so an unknown one fails even a
/// `--version` probe. `ldemul_choose_mode` drops a leading "gld".
fn gnu_emulation_prescan(argv: &[&str]) -> Result<()> {
    let mut chosen = bald_env::get_string(bald_env::Var::LdEmulation);
    let mut args = argv.iter();
    // Only the separate spelling: bald's own grammar takes ld64 and PE
    // options that also begin with -m (-map, -major-os-version=...).
    while let Some(&arg) = args.next() {
        if arg == "-m" {
            chosen = args.next().map(|name| (*name).to_owned());
        }
    }
    match chosen {
        Some(name) => bald_args_values::check_emulation(name.strip_prefix("gld").unwrap_or(&name)).map(drop),
        None => Ok(()),
    }
}

/// lld rejects a malformed glob in any option that takes one; the matchers
/// behind these options would otherwise take it literally.
fn check_lld_globs(diagnostics: &Diagnostics, state: &ParseState<'_>) -> Result<()> {
    let check = |option: &str, pattern: &[u8], echo: bool| -> Result<()> {
        bald_llvm_glob::normalize(pattern).map(|_| ()).map_err(|error| {
            let error = error.replacen("pattern: ", "pattern, ", 1);
            let pattern = String::from_utf8_lossy(pattern);
            if echo { anyhow::anyhow!("{option}: {error}: {pattern}") } else { anyhow::anyhow!("{option}: {error}") }
        })
    };
    if let SectionOrder::ShuffleMatching(rules) = &state.elf_layout.section_order {
        rules.iter().try_for_each(|(glob, _)| check("--shuffle-sections=", glob.as_bytes(), true))?;
    }
    for (glob, _, _) in &state.optimization.remap_inputs {
        check("--remap-inputs", glob, true)?;
    }
    for (glob, _) in &state.elf_link.z.flags.dead_reloc {
        check("-z dead-reloc-in-nonalloc=", glob.as_bytes(), true)?;
    }
    for glob in &state.elf_dynamic.undefined_glob {
        check("--undefined-glob", glob.as_bytes(), true)?;
    }
    for glob in diagnostics.backrefs_exclude_globs() {
        check("--warn-backrefs-exclude", glob.as_bytes(), true)?;
    }
    for (glob, _) in &state.elf_layout.compress_rules {
        check("--compress-sections", glob.as_bytes(), false)?;
    }
    for glob in &state.diagnostics.why_live {
        check("--why-live", glob.as_bytes(), false)?;
    }
    Ok(())
}

struct FinalizedPaths {
    auxiliary_files: Vec<PathBuf>,
    separate_debug_file: Option<PathBuf>,
    time_trace: Option<PathBuf>,
}

fn finalize_state(diagnostics: &Diagnostics, state: &mut ParseState<'_>) -> Result<FinalizedPaths> {
    bald_args_lto::validate_thread_jobs(state)?;
    if state.common.lld {
        check_lld_globs(diagnostics, state)?;
    }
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
    // GNU's bare-metal emulation defaults (TARGET2 as REL32, ...) are not LLD's.
    state.optimization.arm.bare_metal &= !state.common.lld;
    if !state.common.lld
        && !state.common.relocatable
        && state.optimization.arm.bare_metal
        && state.script.script_sections.is_none()
        && state.optimization.emulation.is_some_and(|a| a.is_aarch64())
    {
        if !state.elf_link.z.relro_explicit {
            state.elf_link.z.relro = false;
        }
        if !state.elf_layout.section_start.iter().any(|(name, _)| name == ".stack") {
            state.elf_layout.section_start.push((".stack".into(), 0x80000));
        }
        state.elf_dynamic.defsyms.push(("_stack".into(), 0x80000));
    }
    // Event endpoints still name the source command program. INSERT can prune
    // duplicate PROVIDEs, so preserve that program before applying its ranges.
    bald_args_defsym_order::implicit::snapshot(&mut state.script.script_sections, &mut state.elf_dynamic);
    if let Some(sections) = state.script.script_sections.as_mut()
        && sections.pending_inserts
    {
        bald_script_inserts::apply(sections)?;
        sections.pending_inserts = false;
    }
    let dynamic = &mut state.elf_dynamic;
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
    if state.common.lld {
        state.script.defsyms_only |= promote_wrapped_definitions(
            &mut state.script.script_sections,
            &mut dynamic.defsyms,
            &mut dynamic.defsym_aliases,
            &dynamic.wrap,
        );
    }
    let mut sections = state.script.script_sections.as_mut();
    if let Some(script) = sections.as_deref_mut() {
        script.lld = state.common.lld;
    }
    if state.common.lld {
        bald_script_wrap::roots::original_reads(
            sections.as_deref(),
            &dynamic.defsym_aliases,
            &dynamic.wrap,
            &mut dynamic.wrap_script_reads,
        );
        bald_script_wrap::rename_value_names(&mut dynamic.defsyms, &dynamic.wrap);
        bald_script_wrap::rename_assignments(sections.as_deref_mut(), &mut dynamic.defsym_aliases, &dynamic.wrap);
    }
    bald_script_wrap::rename_references(sections, &mut dynamic.defsym_aliases, &dynamic.wrap);
    let common_page_size = if state.common.lld && state.elf_layout.magic != bald_args_elf::Magic::Normal {
        Some(1)
    } else {
        state.elf_link.z.flags.common_page_size
    };
    if let (Some(size), Some(sections)) = (common_page_size, state.script.script_sections.as_mut()) {
        sections.set_common_page_size(size);
    }
    bald_args_script::validate_classes(state.script.script_sections.as_ref())?;
    bald_args_script::apply_address_overrides(state);
    if state.elf_layout.build_id_ignored {
        diagnostics.warn(format_args!("unrecognized --build-id style ignored"));
    }
    (state.script.warnings.drain(..)).for_each(|w| diagnostics.warn(format_args!("{w}")));
    (state.optimization.memtag).settle(|w| diagnostics.warn(format_args!("{w}")));
    match (state.elf_link.orphan_handling, state.script.script_sections.as_mut()) {
        (OrphanHandling::Place, _) => {}
        (OrphanHandling::Discard, Some(sections)) if sections.insert().is_none() => {
            sections.set_discard_orphans();
        }
        _ => {}
    }
    bald_args_script::load_script_named_files(state)?;
    if !state.common.lld
        && let (Some(common), Some(maximum)) = (state.elf_link.z.flags.common_page_size, state.elf_link.z.max_page_size)
        && common > maximum
    {
        bail!("common page size ({common:#x}) > maximum page size ({maximum:#x})");
    }
    if let (order @ (SectionOrder::SortByName | SectionOrder::SortByAlignment), Some(sections)) =
        (&state.elf_layout.section_order, state.script.script_sections.as_mut())
    {
        bald_script_sort_section::apply(sections, *order == SectionOrder::SortByAlignment);
    }
    if state.common.lld && state.elf_link.orphan_handling == OrphanHandling::Discard {
        bail!("unknown --orphan-handling mode: discard");
    }
    state.finish_output_format()?;
    if !state.common.lld && state.optimization.oformat.is_some() {
        // Keep the requested address origin while suppressing ELF-only tables.
        if state.common.shared || state.elf_layout.pie {
            state.common.image_base.get_or_insert(0);
        }
        state.common.shared = false;
        state.elf_layout.pie = false;
        state.elf_layout.static_mode = true;
        state.elf_layout.dynamic_linker.clear();
        state.elf_layout.dynamic_linker_given = false;
        state.elf_layout.eh_frame_hdr = false;
    }
    if !state.common.lld
        && state.optimization.oformat.is_none()
        && let Some(format) = &state.common.information.output_format
    {
        // GNU's CLI target replaces the script target for every ELF link.
        state.script.script_targets.clear();
        state.script.script_targets.push(format.clone());
    }
    if state.common.relocatable {
        // A partial link cannot consume a shared library, even after -Bdynamic.
        for input in &mut state.input.inputs {
            input.link_static = true;
        }
    }
    // A replacing script controls .eh_frame_hdr placement, as in GNU ld.
    if !state.elf_layout.eh_frame_hdr_explicit
        && (state.optimization.oformat.is_some()
            || state.script.script_sections.as_ref().is_some_and(|sc| sc.insert().is_none()))
    {
        state.elf_layout.eh_frame_hdr = false;
    }
    if state.macho.ld64_syntax && state.macho.arch.is_none() {
        bail!("must specify -arch");
    }
    if state.macho.icf_safe_thunks && state.macho.arch.as_deref().is_some_and(|arch| !arch.starts_with("arm64")) {
        bail!("--icf=safe_thunks is only supported on arm64 targets");
    }
    if state.macho.platform_variant.is_some() && !state.common.shared && !state.macho.bundle {
        bail!("zippered output requires -dylib or -bundle");
    }
    if state.macho.bundle_loader.is_some() && !state.macho.bundle {
        bail!("-bundle_loader can only be used with MachO bundle output");
    }
    state.take_script_entry();
    if !state.elf_dynamic.version_text.is_empty() {
        state.elf_dynamic.version_script = Some(
            bald_args_implicit_directives::version_files(&state.elf_dynamic.version_text, state.common.lld)
                .map_err(|e| context_error_literal(e, "version script"))?,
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
        state.common.lld,
    );
    for directory in &mut state.input.lib_dirs {
        if state.common.lld {
            if directory.as_os_str().as_encoded_bytes().starts_with(b"=")
                && let Some(tail) = directory.to_str().and_then(|path| path.strip_prefix('='))
            {
                *directory = match state.elf_link.sysroot.as_deref().filter(|root| !root.as_os_str().is_empty()) {
                    Some(root) => root.join(tail.trim_start_matches('/')),
                    None => PathBuf::from(tail),
                };
            }
        } else {
            *directory = expand_sysroot_path(directory, state.elf_link.sysroot.as_deref());
        }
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
    let separate_debug_file = state
        .diagnostics
        .separate_debug_on
        .then(|| state.diagnostics.separate_debug_file.take().unwrap_or_else(|| beside_output(".dbg")));
    let time_trace = state.common.time_trace_on.then(|| {
        state.common.time_trace.take().unwrap_or_else(|| {
            beside_output(if state.common.llvm_grammar || state.pe.lld_link {
                ".time-trace.json"
            } else {
                ".time-trace"
            })
        })
    });
    Ok(FinalizedPaths { auxiliary_files: std::mem::take(&mut state.common.aux_files), separate_debug_file, time_trace })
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
        deferred_print: _,
        shared_seen: _,
        lld: _,
        llvm_grammar: _,
        cross_driver_options: _,
        information: _,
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

/// The incremental layout unless the command line asked for it or against
/// it: on, except for links that look like release builds or place sections
/// themselves. Release builds want the smallest output, which the layout's
/// slack and kept sections work against: `-O1` and above is what rustc passes
/// for them; `--gc-sections` is not, since rustc passes it to every build. A
/// `-T` script or a section address fixes where sections go, and the slack
/// would push them into each other or out of their memory regions. lld-link
/// command lines decide it in the PE driver. Without `allowed`, the default
/// is off everywhere.
fn finish_incremental(state: &mut ParseState<'_>, allowed: bool) {
    if state.elf_link.incremental_explicit || allowed && state.pe.lld_link {
        return;
    }
    state.elf_link.incremental = allowed
        && !(state.common.relocatable
            || state.common.strip_all
            || state.common.icf != bald_args_common::IcfArg::None
            || state.macho.optimize > 0
            || state.script.explicit_script
            || !state.elf_layout.section_start.is_empty());
}

fn finish_parse<'arg>(
    diagnostics: &Diagnostics,
    mut state: ParseState<'arg>,
    pe_gnu: bool,
    default_incremental: bool,
) -> Result<Args<'arg>> {
    if state.macho.ld64_syntax && state.diagnostics.save_temps {
        bail!("option -save-temps is not supported by bald: Mach-O LTO keeps no intermediate files");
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
    // GNU ld's lexsup.c refuses the pair too.
    if state.elf_link.z.no_section_headers && state.common.relocatable {
        bail!("-r and -z nosectionheader may not be used together");
    }
    if state.common.lld && state.elf_link.z.no_section_headers {
        state.common.strip_all = true;
        state.diagnostics.gdb_index = false;
    }
    // The kept records would name symbols the stripped table no longer has.
    if state.common.lld && state.optimization.emit_relocs && state.common.strip_all && !state.common.relocatable {
        bail!("--strip-all and --emit-relocs may not be used together");
    }
    state.elf_link.keep_shared_unresolved(&state.common);
    finish_incremental(&mut state, default_incremental);
    let FinalizedPaths { auxiliary_files: aux_files, separate_debug_file, time_trace } =
        finalize_state(diagnostics, &mut state)?;
    state.finish_map_file(pe_gnu);
    // GNU ld's lang_end lists the entry as an undefined -u name, except in
    // -r output and for an implicit entry of -shared output.
    let elf_gnu = !state.common.lld && !pe_gnu && !state.pe.lld_link && !state.macho.ld64_syntax;
    // A replacing script without ENTRY falls back on `start`, which lang_end
    // only looks up: after_parse_default lists no entry it was not given.
    let fallback_entry = (state.script.script_sections.as_ref()).is_some_and(|sc| sc.insert().is_none());
    let entry_listed =
        state.common.entry_explicit || state.common.entry_from_script || !state.common.shared && !fallback_entry;
    if elf_gnu && entry_listed && !state.common.relocatable {
        let name = state.common.entry_native.as_deref().unwrap_or(state.common.entry.as_bytes()).to_vec();
        if !name.is_empty() && !state.elf_dynamic.undefined.iter().any(|known| known.as_bytes() == name) {
            state.elf_dynamic.undefined.push(name.into());
        }
    }
    let no_standard_libraries = state.common.information.no_standard_libraries;
    let standard_library_dirs = !no_standard_libraries && !state.common.lld && !pe_gnu;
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
        as_needed,
        copy_needed: _,
        whole_archive: _,
        link_static,
        binary_format: _,
        lazy_objects: _,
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
    let common =
        build_common_args(inputs, lib_dirs, common, aux_files, time_trace, no_section_headers, allow_multiple_def);
    let (gcc_plugin, llvm_options) = (elf_link.plugin.is_some(), &common.llvm_options);
    let plugin_opts = &elf_link.plugin_opts;
    bald_args_pe_compat::mingw_lto(gcc_plugin, pe_gnu, plugin_opts, llvm_options, &mut pe)?;
    pe.excluded_libraries = elf_dynamic.exclude_libs.clone();
    pe.call_graph_profile_sort = optimization.call_graph_profile_sort.enabled();
    pe.call_graph_order = optimization.call_graph_order.clone();
    pe.call_graph_order_file = optimization.call_graph_order_file;
    let elf = build_elf_args(
        ElfBuildStates { layout: elf_layout, link: elf_link, dynamic: elf_dynamic, diagnostics, script, optimization },
        output_kind,
        separate_debug_file,
        aux_hash,
        (standard_library_dirs, no_standard_libraries),
        link_static,
        as_needed,
    );
    let mut elf = elf;
    bald_args_ordering_fragment::apply(&mut elf)?;
    elf.linking.lld_bracket_error = lld_bracket_error;
    elf.linking.lld_options = lld_options;
    if elf.linking.in_implib.is_some() && !elf.linking.cmse_implib {
        bail!("--in-implib may not be used without --cmse-implib");
    }
    if elf.linking.cmse_implib || !elf.linking.ld_lld {
        elf.linking.out_implib = pe.out_implib.clone();
    }
    Ok(Args { relink_ignored_args, common, macho, pe, elf })
}

fn finish_information(state: &mut ParseState<'_>, pe_gnu: bool) -> Option<String> {
    if !state.common.information.print_output_format && !state.elf_link.verbose {
        return None;
    }
    let arch = state.optimization.emulation.unwrap_or_else(bald_args_gnu_defaults::host);
    let format = state.common.information.output_format.as_deref().unwrap_or_else(|| {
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
    if state.elf_link.verbose && !state.common.lld && !pe_gnu && !state.pe.lld_link && !state.macho.ld64_syntax {
        let dirs = if state.common.information.no_standard_libraries {
            Vec::new()
        } else {
            bald_args_gnu_defaults::search_dirs(arch)
        };
        if state.elf_link.verbose {
            let text = bald_args_gnu_defaults::verbose_with_bind_now(
                format,
                state.common.image_base.unwrap_or_else(|| {
                    if state.common.shared || state.elf_layout.pie { 0 } else { arch.default_image_base() }
                }),
                &dirs,
                state.elf_link.z.now,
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

// Wrapped command definitions use the same persistent provenance as scripts.
fn promote_wrapped_definitions(
    sections: &mut Option<bald_script_sections::Sections>,
    values: &mut Vec<(String, u64)>,
    aliases: &mut Vec<(String, String)>,
    wrap: &[String],
) -> bool {
    if wrap.is_empty() || (values.is_empty() && aliases.is_empty()) {
        return false;
    }
    let wrapped: std::collections::HashSet<_> = wrap.iter().map(String::as_str).collect();
    let affected = |name: &str| {
        wrapped.contains(name)
            || name.strip_prefix("__wrap_").is_some_and(|n| wrapped.contains(n))
            || name.strip_prefix("__real_").is_some_and(|n| wrapped.contains(n))
    };
    let mut assignments = Vec::new();
    let mut append = |name: String, expr| {
        assignments.push(bald_script_expr::Assign {
            wrapped_name: None,
            id: bald_script_expr::AssignId::from_u32(0),
            name: name.into(),
            expr: bald_script_expr::Expr::CommandLine(Box::new(expr)),
            provide: false,
            hidden: false,
            overlay_boundary: false,
        });
    };
    values.retain_mut(|(name, value)| {
        if !affected(name) {
            return true;
        }
        append(std::mem::take(name), bald_script_expr::Expr::Num(*value));
        false
    });
    aliases.retain_mut(|(name, target)| {
        if !affected(name) {
            return true;
        }
        append(std::mem::take(name), bald_script_expr::Expr::Sym(std::mem::take(target).into()));
        false
    });
    bald_args_defsym_order::append_assignments(sections, assignments)
}

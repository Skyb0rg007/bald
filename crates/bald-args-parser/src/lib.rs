#![forbid(clippy::pub_use)]
pub mod information;
mod pe_lld;
mod short;
use anyhow::{Result, bail};
use bald_args_common::InputKind;
use bald_args_diagnostics::Diagnostics;
use bald_args_pe_options::slash;
use bald_args_spelling::canonical_option;
use bald_args_state::{ParseAction, ParseState, PrintRequest};
use bald_driver_options::Driver;
use std::borrow::Cow;
use std::ops::ControlFlow;
use std::path::PathBuf;
pub type OptionsOutcome<'arg> = ControlFlow<PrintRequest, ParseState<'arg>>;
pub fn parse_options<'arg>(
    diagnostics: &Diagnostics,
    (chroot, pe_gnu, mut pe_flags, lld, driver): (Option<PathBuf>, bool, slash::Flags, bool, Driver),
    native_argv: bald_native_argv::Parse,
    script_remap: Option<bald_args_elf::InputRemap>,
    requested_incremental: Option<bool>,
    (words, split_lld): (&[&'arg str], bool),
) -> Result<OptionsOutcome<'arg>> {
    let mut state = ParseState::default();
    // BALD_INCREMENTAL stands for `--[no-]incremental` ahead of every
    // argument, so that any on the command line (`/INCREMENTAL[:NO]` too)
    // wins.
    if let Some(on) = requested_incremental {
        state.elf_link.set_incremental(on);
    }
    state.common.chroot = chroot;
    state.script.file_remap = script_remap;
    state.input.native_argv = native_argv;
    let dirs = if split_lld {
        bald_driver_options::scan::lld_library_paths(words, driver).map(PathBuf::from).collect()
    } else {
        Vec::new()
    };
    state.set_lld(lld, dirs);
    let mut rest = words.iter().copied();
    let argv = &mut bald_args_spelling::JoinedValues::new(&mut rest, split_lld);
    diagnostics.set_lld(lld);
    state.common.llvm_grammar = driver.llvm();
    // The automatic driver accepts GNU spellings even with LLD's ELF rules.
    let syntax = matches!(driver, Driver::Elf | Driver::Mingw);
    if driver.llvm() {
        state.common.reproduce = bald_env::get(bald_env::Var::LldReproduce).map(PathBuf::from);
    }
    state.common.cross_driver_options = driver == Driver::Native;
    state.macho.ld64_syntax = driver == Driver::Macho;
    state.pe.lld_link = driver == Driver::Coff;
    state.pe.lld_mingw = driver == Driver::Mingw;
    if matches!(driver, Driver::Coff | Driver::Mingw) {
        state.pe.timestamp = bald_args_pe_gnu::source_date_epoch().unwrap_or(0);
    }
    let mut empty_input = false;
    let mut mingw_build_id = pe_lld::BuildId::default();
    let mut short_options = Vec::new();
    let mut mingw_xlink = Vec::new();
    let mut retry = None;
    while let Some((expanded, source)) =
        retry.take().or_else(|| short_options.pop().or_else(|| argv.next()).map(|arg| (None, arg)))
    {
        let arg = expanded.as_deref().unwrap_or(source);
        if state.input.native_argv.active() && bald_args_native::handle(&mut state, arg)? {
            continue;
        }
        if arg.is_empty() {
            // ld.lld skips an empty argument (`-Wl,` leaves one); GNU ld
            // looks for a file of that name.
            if syntax || state.common.lld {
                continue;
            }
            empty_input = true;
        }
        // lld-link's help switches, in any case and with either prefix.
        if driver == Driver::Coff
            && matches!(arg.to_ascii_lowercase().as_str(), "/?" | "-?" | "/help" | "-help" | "--help")
        {
            return Ok(ControlFlow::Break(PrintRequest::Help));
        }
        // Relative files and nested absolute paths cannot be options. Avoid
        // PE option dispatch and lowercasing for ordinary absolute inputs.
        if !arg.starts_with(['-', '/']) || slash::is_nested_absolute_path(arg) {
            state.input.push_file(source);
            continue;
        }
        if arg.starts_with('/') && !matches!(driver, Driver::Native | Driver::Coff) {
            state.input.push_file(source);
            continue;
        }
        let normalized = (driver == Driver::Coff).then(|| bald_driver_options::normalize_coff(arg)).flatten();
        let arg = normalized.as_deref().unwrap_or(arg);
        if matches!(arg, "--flavor" | "-flavor") {
            bail!("{arg} must be the first option and may only be specified once");
        }
        if arg == "--personality" || arg.starts_with("--personality=") {
            bail!("--personality was removed; start with --flavor ld.bfd or --flavor ld.lld");
        }
        let Some(option) = bald_driver_options::validate(driver, arg) else {
            if driver == Driver::Coff {
                if arg.starts_with('/') && std::path::Path::new(arg).is_file() {
                    state.input.push_file(normalized.map_or(Cow::Borrowed(source), Cow::Owned));
                    continue;
                }
                if arg.starts_with('/') {
                    bail!("unknown option {}", arg.split(':').next().unwrap_or(arg));
                }
                diagnostics.warn(format_args!("ignoring unknown argument '{arg}'"));
                continue;
            }
            bail!("unknown argument: {arg}");
        };
        if driver == Driver::Macho && arg == "-i" {
            diagnostics.warn(format_args!("-i is undocumented and ignored"));
            continue;
        }
        if driver == Driver::Coff && arg[1..].eq_ignore_ascii_case("summary") {
            state.common.stats = true;
            continue;
        }
        // Record token identity after operands/`--`: text alone cannot classify a switch.
        if matches!(arg, "--stats" | "-stats" | "-print_statistics" | "--no-fork")
            || arg.starts_with("-plugin-opt=-fresolution=")
        {
            state.relink_ignored_args.push(source);
        }
        if !syntax
            && !matches!(driver, Driver::Macho | Driver::Coff)
            && let Some(short) = short::misread_long_option(arg)
        {
            bail!("{arg}: GNU ld reads this as -{short} {}; spell the long option with two dashes (-{arg})", &arg[2..]);
        }
        let arg = if arg == "-undefined" && driver == Driver::Macho {
            arg
        } else if arg == "-undefined" && matches!(driver, Driver::Gnu | Driver::GnuPe) {
            "--undefined"
        } else if arg.starts_with('-') && !option.short_joined {
            if expanded.is_some() { argv.split_expanded(arg, source) } else { argv.split(source) }
        } else {
            arg
        };
        let original_arg = arg;
        let canonical = if option.short_joined || matches!(driver, Driver::Macho | Driver::Coff) {
            None
        } else {
            canonical_option(arg, syntax)
        };
        let arg = canonical.as_deref().unwrap_or(arg);
        if pe_gnu && !syntax && (arg == "-Ttext-segment" || arg.starts_with("-Ttext-segment=")) {
            if arg == "-Ttext-segment" {
                argv.next().ok_or_else(|| anyhow::anyhow!("-Ttext-segment requires an argument"))?;
            }
            continue;
        }
        if pe_gnu && syntax && pe_lld::handle(arg, original_arg, &mut mingw_build_id)? {
            continue;
        }
        if arg.starts_with("--")
            && let Some(name) = bald_args_targets::option(arg)
        {
            state.elf_link.target_options.push(name);
        }
        if let Some(name) = bald_args_targets::negative_option(arg) {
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
        if matches!(arg, "-soname" | "--soname" | "-h") || arg.starts_with("-soname=") || arg.starts_with("--soname=") {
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
        if let Some(options) = bald_args_pe_compat::mingw_option(arg, pe_gnu, || argv.next(), &mut state.pe)? {
            pe_flags.gnu_option(arg);
            if driver == Driver::Mingw && arg.trim_start_matches('-').split('=').next() == Some("Xlink") {
                mingw_xlink.extend(options);
            } else {
                pe_lld::forward_options(options, &mut state, diagnostics, &mut pe_flags)?;
            }
            continue;
        }
        if (matches!(driver, Driver::Native | Driver::Coff) || pe_gnu)
            && slash::handle(original_arg, &mut state, diagnostics, &mut pe_flags)?
        {
            continue;
        }
        if !arg.starts_with('-') {
            if matches!(driver, Driver::Native | Driver::Coff) || pe_gnu {
                slash::check_input(arg)?;
            }
            state.input.push_file(normalized.map_or(Cow::Borrowed(source), Cow::Owned));
            continue;
        }
        if !syntax
            && !state.macho.ld64_syntax
            && (!original_arg.starts_with("--") || pe_gnu)
            && original_arg.len() > 2
            && let Some(expanded) = (if pe_gnu {
                bald_args_spelling::gnu_abbreviation_iter(original_arg, bald_args_pe_gnu::long_options())
            } else {
                bald_args_spelling::gnu_abbreviation_target(
                    original_arg,
                    std::iter::empty(),
                    state.optimization.emulation.is_some_and(|arch| arch.is_riscv()),
                )
            })
            .map_err(anyhow::Error::msg)?
        {
            retry = Some((Some(argv.retry_expanded(expanded)), source));
            continue;
        }
        let long = pe_gnu.then(|| bald_args_pe_gnu::long_option(arg)).flatten();
        let arg = long.as_deref().unwrap_or(arg);
        if !syntax
            && !state.common.cross_driver_options
            && !state.macho.ld64_syntax
            && let Some(flags) = short::expand(arg)?
        {
            for flag in &flags[1..] {
                if flag.as_bytes()[1] != arg.as_bytes()[1] {
                    diagnostics.warn(format_args!("grouped short command line options are deprecated: {arg}"));
                }
            }
            short_options.extend(flags.into_iter().rev());
            continue;
        }
        pe_flags.gnu_option(arg);
        if pe_gnu && bald_args_pe_defaults::gnu::option(&mut state, arg, || argv.next())? {
            continue;
        }
        // GNU's optional -G operand is numeric; otherwise this is the
        // Solaris spelling of -shared and the next argument stays in argv.
        let arg = if arg == "-G" && !syntax && !state.macho.ld64_syntax {
            if let Some(value) = argv.next() {
                if bald_args_values::parse_c_u64(value).is_some() {
                    continue;
                }
                argv.prepend(value);
            }
            "-shared"
        } else {
            arg
        };
        match bald_args_parse_a::handle(
            diagnostics,
            arg,
            argv,
            bald_args_parse_a::State {
                formats: &mut state.script.input_format_events,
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
            if !syntax
                && !pe_gnu
                && !state.macho.ld64_syntax
                && error.downcast_ref::<bald_args_common::UnknownFlag>().is_some()
                && let Some(expanded) = bald_args_spelling::gnu_abbreviation_target(
                    original_arg,
                    std::iter::empty(),
                    state.optimization.emulation.is_some_and(|arch| arch.is_riscv()),
                )
                .map_err(anyhow::Error::msg)?
            {
                retry = Some((Some(argv.retry_expanded(expanded)), source));
                continue;
            }
            return Err(error);
        }
    }
    anyhow::ensure!(
        !(lld
            && state.common.shared
            && state.elf_layout.pie
            && !(state.macho.ld64_syntax || state.macho.output_option.is_some())),
        "-shared and -pie may not be used together"
    );
    if let Some(name) = state.common.information.output_format.as_deref() {
        bald_args_parse_c::optimization::oformat(lld, name)?;
    }
    bald_args_script_command::finish_default(&mut state)?;
    pe_lld::finish_xlink(mingw_xlink, &mut state, diagnostics, &mut pe_flags)?;
    if pe_gnu && syntax {
        state.pe.include_glob.append(&mut state.elf_dynamic.undefined_glob);
    }
    slash::finish(&mut state, pe_flags)?;
    if state.pe.lld_link && !state.pe.lld_mingw {
        state.pe.export_all_symbols = false;
    }
    if pe_gnu {
        bald_args_pe_defaults::gnu::finish(&mut state);
    }
    if pe_gnu && syntax {
        // The MinGW driver adds -build-id by default, including with a
        // PDB; stripping suppresses only that default, not an explicit ID.
        state.pe.build_id = mingw_build_id
            .finish(!state.common.strip_all && !state.common.strip_debug || state.pe.pdb.is_some(), diagnostics);
    }
    if state.common.fatal_warnings && (lld || driver == Driver::Coff) {
        diagnostics.report_warnings_as_errors();
    }
    if driver == Driver::Coff && state.common.fatal_warnings && diagnostics.warnings() != 0 {
        // lld-link reported each warning as an error and adds nothing more.
        return Err(bald_error::fatal_warnings().into_anyhow());
    }
    if empty_input && state.pe.lld_link {
        state.input.inputs.retain(|input| {
            !matches!(&input.kind,
            InputKind::File(path) if input.direct && path.is_empty())
        });
    }
    Ok(ControlFlow::Continue(state))
}

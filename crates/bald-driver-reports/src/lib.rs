use anyhow::{Context as _, Result as AnyResult};
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use bald_error_core::ErrorKind;
use bald_input_format::InputFormat;
use bald_output_io::OutputTransaction;

pub fn uses_pe_only_options(args: &Args<'_>) -> bool {
    args.pe.gnu_pe_option.is_some()
        || args.pe.pdb.is_some()
        || (args.pe.out_implib.is_some() && !args.elf.linking.cmse_implib && args.elf.linking.ld_lld)
        || args.pe.output_def.is_some()
        || args.pe.export_all_symbols
        || !args.pe.exports.is_empty()
        || !args.pe.definitions.is_empty()
}

/// GNU ld's ELF emulations know no PE option: one is an unknown flag.
pub fn pe_only_options_error(args: &Args<'_>) -> bald_error_core::Error {
    if let Some(flag) = &args.pe.gnu_pe_option {
        return bald_error::message(ErrorKind::InvalidInvocation, format!("unknown flag: {flag} (a PE/COFF option)"));
    }
    bald_error::message(
        ErrorKind::UnsupportedFeature,
        "--pdb/--out-implib/--output-def/--export-all-symbols/--export and /DEF require a PE/COFF link",
    )
}

/// Whether the link reports what reading its inputs finds, which a null
/// link or patch does not read: such a link never stores a null key.
/// `--dependency-file` is served from the cached input list instead.
pub fn reports_reading_inputs(args: &Args<'_>) -> bool {
    let diagnostics = &args.elf.diagnostics;
    args.common.reproduce.is_some()
        || args.common.trace != 0
        || args.elf.linking.verbose
        || args.elf.linking.print_gc_sections
        || args.elf.layout.print_icf_sections
        || args.elf.optimization.print_memory_usage
        || diagnostics.why_extract.is_some()
        || diagnostics.print_archive_stats.is_some()
        || diagnostics.print_symbol_counts.is_some()
        || diagnostics.print_symbol_order.is_some()
        || !diagnostics.trace_symbols.is_empty()
        || !diagnostics.why_live.is_empty()
        || diagnostics.cref
        || diagnostics.print_dependencies
        // Split DWARF units are backend outputs, not part of the image cache.
        || args.pe.lto_tuning.dwo_dir.is_some()
        || args.pe.lto_tuning.save_temps.is_some()
}

/// Check switches that only make sense for the detected input format.
pub fn validate_format_options(args: &Args<'_>, input_format: InputFormat) -> bald_error_core::Result<()> {
    if input_format != InputFormat::Macho
        && let Some(option) = args.macho.output_option.or(args.macho.arch.is_some().then_some("-arch"))
    {
        return Err(bald_error::message(ErrorKind::InvalidInvocation, format!("{option} requires Mach-O inputs")));
    }
    if input_format != InputFormat::Coff
        && let Some(option) = args.common.pe_dll_option
    {
        return Err(bald_error::message(ErrorKind::InvalidInvocation, format!("{option} requires PE/COFF inputs")));
    }
    if input_format != InputFormat::Elf {
        if let Some(option) = args.elf.layout.content.explicit_elf_option {
            return Err(bald_error::message(
                ErrorKind::InvalidInvocation,
                format!("{} requires ELF inputs", option.spelling()),
            ));
        }
        let options = &args.elf.optimization;
        if options.emulation.is_some() || options.oformat_explicit || options.oformat.is_some() {
            let option = if options.emulation.is_some() {
                "an ELF -m emulation"
            } else if options.oformat_explicit {
                "--oformat"
            } else {
                "OUTPUT_FORMAT"
            };
            let format = match input_format {
                InputFormat::Elf => "ELF",
                InputFormat::Macho => "Mach-O",
                InputFormat::Coff => "PE/COFF",
                InputFormat::Wasm => "WebAssembly",
            };
            return Err(bald_error::message(
                ErrorKind::UnsupportedFeature,
                format!("{option} requires ELF inputs; this link is {format}"),
            ));
        }
    }
    if !args.elf.script.script_targets.is_empty() && !matches!(input_format, InputFormat::Elf | InputFormat::Coff) {
        return Err(bald_error::message(
            ErrorKind::UnsupportedFeature,
            format!(
                "OUTPUT_FORMAT/OUTPUT_ARCH in a linker script constrains an ELF target; this link is {input_format:?}"
            ),
        ));
    }
    let script = &args.elf.script;
    if script.script_sections.is_some()
        && !script.defsyms_only
        && !matches!(input_format, InputFormat::Elf | InputFormat::Coff)
    {
        return Err(bald_error::message(
            ErrorKind::UnsupportedFeature,
            "a linker script's SECTIONS command is an ELF feature; this link is not ELF",
        ));
    }
    if let Some(be8) = args.elf.optimization.arm_be8
        && input_format != InputFormat::Elf
    {
        return Err(bald_error::message(
            ErrorKind::InvalidInvocation,
            format!(
                "--be{} applies to big-endian ARM ELF only; this link is {input_format:?}",
                if be8 { 8 } else { 32 }
            ),
        ));
    }
    Ok(())
}

/// Check the output stream before any of the link's reports write to it.
#[cold]
pub fn check_stdout(args: &Args<'_>) -> bald_error_core::Result<()> {
    let common = &args.common;
    let diagnostics = &args.elf.diagnostics;
    let linking = &args.elf.linking;
    let paths = [
        common.map_file.as_deref(),
        common.dependency_file.as_deref(),
        common.time_trace.as_deref(),
        diagnostics.why_extract.as_deref(),
        diagnostics.print_archive_stats.as_deref(),
        diagnostics.print_symbol_counts.as_deref(),
        diagnostics.print_symbol_order.as_deref(),
        linking.print_gc_sections_file.as_deref(),
        args.pe.map.as_deref(),
        args.pe.lld_map.as_deref(),
        args.pe.output_def.as_deref(),
        args.pe.manifest_file.as_deref(),
        args.pe.full_path_rsp.as_deref(),
        args.pe.print_symbol_order.as_deref(),
    ];
    if common.version_banner.is_some()
        || common.trace != 0
        || diagnostics.print_map
        || diagnostics.cref && common.map_file.is_none()
        || diagnostics.print_dependencies
        || !diagnostics.why_live.is_empty()
        || !diagnostics.trace_symbols.is_empty()
        || args.elf.optimization.print_memory_usage
        || args.elf.layout.print_icf_sections
        || linking.print_gc_sections && linking.ld_lld && linking.print_gc_sections_file.is_none()
        || args.macho.why_load
        || args.macho.print_dylib_search
        || args.pe.print_search_paths
        || paths.into_iter().flatten().any(bald_special_output::names_stdout)
    {
        return Err(bald_error::message(
            ErrorKind::InvalidInvocation,
            "cannot write both the linked image and text reports to standard output",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct CommandLine<'a> {
    pub program: Option<&'a std::ffi::OsStr>,
    pub frontend: Option<InputFormat>,
    pub argv: &'a [&'a str],
}

pub fn write_side_reports(
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    args: &Args<'_>,
    command: CommandLine<'_>,
    dependencies: &[std::path::PathBuf],
    phases: &[bald_timing::PhaseSample],
    elf: bool,
) -> AnyResult<()> {
    if let Some(path) = &args.common.time_trace {
        bald_timing::write_time_trace(path, args.common.time_trace_granularity, phases, output_transaction)?;
    }
    if let Some(path) = &args.common.reproduce {
        write_reproduction(diagnostics, output_transaction, args, command, dependencies, elf, path)?;
    }
    Ok(())
}

// Keep reproduction-only collections and remap machinery out of the ordinary
// report path's frame and instruction working set.
#[cold]
#[inline(never)]
fn write_reproduction(
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    args: &Args<'_>,
    command: CommandLine<'_>,
    dependencies: &[std::path::PathBuf],
    elf: bool,
    path: &std::path::Path,
) -> AnyResult<()> {
    let remap = args.elf.optimization.input_remap();
    let binary_inputs: Vec<_> = args
        .common
        .inputs
        .iter()
        .enumerate()
        .filter(|(_, input)| elf && input.binary)
        .filter_map(|(position, input)| match &input.kind {
            bald_args_common::InputKind::File(name) => {
                let source = std::path::Path::new(name.as_ref());
                Some((
                    name.as_ref(),
                    remap.as_ref().and_then(|f| f(source, position)).unwrap_or_else(|| source.to_owned()),
                ))
            }
            bald_args_common::InputKind::ScriptFile(file) => file.path.to_str().map(|name| {
                (name, remap.as_ref().and_then(|f| f(&file.path, position)).unwrap_or_else(|| file.path.clone()))
            }),
            bald_args_common::InputKind::NativeFile(_)
            | bald_args_common::InputKind::Lib(_)
            | bald_args_common::InputKind::Framework(_) => None,
        })
        .collect();
    let mut replay_args: Vec<String> = command.argv.iter().map(|arg| (*arg).to_owned()).collect();
    if args.pe.lld_link {
        let mut directories = args.common.lib_dirs.clone();
        if !args.pe.lld_mingw
            && !args.pe.ignore_env
            && let Some(lib) = bald_env::get(bald_env::Var::Lib)
        {
            directories.extend(bald_input_file_name::split_paths(&lib, b';'));
        }
        replay_args.extend(directories.iter().map(|path| format!("/libpath:{}", bald_input_file_name::of_path(path))));
    }
    let argv: Vec<&str> = replay_args.iter().map(String::as_str).collect();
    bald_reproduce::write(
        path,
        &args.common.output,
        &args.common.aux_files,
        dependencies.iter().cloned(),
        &argv,
        bald_args_spelling::program::cli_version(env!("CARGO_PKG_VERSION")),
        &replay_command(command.program, command.frontend, args.pe.lld_link && !args.pe.lld_mingw),
        output_transaction,
        args.common.chroot.as_deref(),
        elf,
        args.pe.lld_link,
        &binary_inputs,
        |file, error| {
            diagnostics.warn(format_args!("--reproduce: cannot read {}: {error}", file.display()));
        },
    )?;
    Ok(())
}

fn replay_command(program: Option<&std::ffi::OsStr>, frontend: Option<InputFormat>, msvc: bool) -> String {
    use bald_args_spelling::program::{flavor, name, target};
    let executable = match frontend {
        Some(InputFormat::Elf) => "bald-elf",
        Some(InputFormat::Macho) => "bald-macho",
        Some(InputFormat::Coff) => "bald-pe",
        Some(InputFormat::Wasm) => "bald-wasm",
        None => "bald",
    };
    let response = if msvc { "/lldignoreenv @response.txt" } else { "@response.txt" };
    let shell_word = |word: &str| {
        !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    // A configured cross linker can derive its default target from tooldir/bin.
    if let Some(alias @ ("ld" | "ld.bfd" | "ld.lld" | "ld.gold" | "ld.mold")) = name(program)
        && let Some(directory) = target(program).filter(|dir| dir.contains('-') && shell_word(dir))
    {
        return format!("./{directory}/bin/{alias} {response}\n\nUse {executable} at {directory}/bin/{alias}.\n");
    }
    match name(program) {
        Some(flavor @ ("ld.bfd" | "ld.lld" | "ld64.lld" | "lld-link")) => {
            format!("{executable} --flavor {flavor} {response}\n")
        }
        Some("link") => format!("{executable} --flavor lld-link {response}\n"),
        Some("ld64") => format!("{executable} --flavor ld64.lld {response}\n"),
        Some(frontend @ ("bald-elf" | "bald-macho" | "bald-pe")) => format!("{frontend} {response}\n"),
        Some(alias)
            if shell_word(alias)
                && (flavor(program).is_some() || matches!(alias, "ld" | "ld.gold") || target(program).is_some()) =>
        {
            format!("{alias} {response}\n\nUse {executable} under the name {alias}.\n")
        }
        _ => format!("{executable} {response}\n"),
    }
}

/// Write the `--dependency-file` make rule: the output depends on every
/// input, and every input depends on nothing — the empty rules are what
/// keep `make` from failing when a header, object or library is deleted.
/// `output` is the path the command line named, which the build's own rule
/// names. The inputs include the files the argument parser read itself
/// (`aux_files`: linker scripts, version scripts, symbol lists), as GNU ld
/// and lld list them: an edit to one must relink too.
pub fn write_dependency_file(
    path: &std::path::Path,
    output: &std::path::Path,
    dependencies: &[std::path::PathBuf],
    aux_files: &[std::path::PathBuf],
    output_transaction: &bald_output_io::OutputTransaction,
) -> AnyResult<()> {
    // Make reads bytes: name the native file, as GNU ld and lld do, rather
    // than a lossy spelling that distinct inputs may share.
    let escape = |text: &mut Vec<u8>, p: &std::path::Path, place| {
        let path = native_bytes(p);
        let target = matches!(place, MakeToken::Target);
        let escaped = (!matches!(place, MakeToken::FinalPrerequisite) && path.ends_with(b"\\"))
            || path.iter().any(|&byte| matches!(byte, b'$' | b' ' | b'\t' | b'#' | b':') || (target && byte == b'%'));
        if escaped {
            make_escape_into(text, &path, place);
        } else {
            text.extend_from_slice(&path);
        }
    };
    let mut seen = rustc_hash::FxHashSet::default();
    let all: Vec<&std::path::PathBuf> =
        (dependencies.iter().chain(aux_files)).filter(|dep| seen.insert(*dep)).collect();
    let mut text = Vec::with_capacity(64 * (all.len() + 1));
    escape(&mut text, output, MakeToken::Target);
    text.push(b':');
    for (index, dep) in all.iter().enumerate() {
        let place = if index + 1 == all.len() { MakeToken::FinalPrerequisite } else { MakeToken::Prerequisite };
        text.extend_from_slice(b" \\\n  ");
        escape(&mut text, dep, place);
    }
    // Use the same whitespace delimiter after the last prerequisite as
    // between prerequisites, including names ending in backslashes.
    text.extend_from_slice(b" \n");
    for dep in &all {
        text.push(b'\n');
        escape(&mut text, dep, MakeToken::Target);
        text.extend_from_slice(b":\n");
    }
    bald_output_io::write_artifact(path, &text, output_transaction)
        .with_context(|| format!("writing --dependency-file {}", path.display()))
}

/// Escape a path for a make rule the way GNU make reads one back (and lld
/// writes one): a `$` doubled, and a space, `#` or `:` escaped with a backslash,
/// doubling the backslashes right before it. Any other backslash is literal
/// to make — doubling it would name a different file.
pub fn make_escape(path: &str) -> String {
    let mut out = Vec::with_capacity(path.len() + 8);
    make_escape_into(&mut out, path.as_bytes(), MakeToken::FinalPrerequisite);
    String::from_utf8(out).expect("escaping inserts only ASCII")
}

/// Unix paths are bytes. Elsewhere a path that is not Unicode has no byte
/// spelling make could reopen; keep the readable replacement there.
fn native_bytes(path: &std::path::Path) -> std::borrow::Cow<'_, [u8]> {
    #[cfg(unix)]
    return std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).into();
    #[cfg(not(unix))]
    match path.to_string_lossy() {
        std::borrow::Cow::Borrowed(text) => text.as_bytes().into(),
        std::borrow::Cow::Owned(text) => text.into_bytes().into(),
    }
}

#[derive(Clone, Copy)]
enum MakeToken {
    Target,
    Prerequisite,
    FinalPrerequisite,
}

// Every special character is ASCII, so multibyte UTF-8 and native bytes
// pass through unchanged.
fn make_escape_into(out: &mut Vec<u8>, path: &[u8], place: MakeToken) {
    let target = matches!(place, MakeToken::Target);
    let mut backslashes = 0;
    for &c in path {
        match c {
            b'$' => out.push(b'$'),
            b'\t' if target => {
                // Make splits raw target tabs before removing backslashes.
                // Expand the tab after that scan, then let target unquoting
                // consume its escape just as it does for an ordinary space.
                out.extend(std::iter::repeat_n(b'\\', backslashes + 1));
                out.extend_from_slice(b"$(subst t,\t,t)");
                backslashes = 0;
                continue;
            }
            b' ' | b'\t' | b'#' | b':' => out.extend(std::iter::repeat_n(b'\\', backslashes + 1)),
            b'%' if target => out.extend(std::iter::repeat_n(b'\\', backslashes + 1)),
            _ => {}
        }
        backslashes = if c == b'\\' { backslashes + 1 } else { 0 };
        out.push(c);
    }
    // Make unquotes before ':' and between prerequisites, but preserves a
    // final run after trimming the rule's trailing whitespace.
    if !matches!(place, MakeToken::FinalPrerequisite) {
        out.extend(std::iter::repeat_n(b'\\', backslashes));
    }
}
pub mod protection;

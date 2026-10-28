//! The LLVM LTO options every output format's command line takes.
use anyhow::{Result, ensure};
use bald_args_state::ParseState;

/// Take an LLVM LTO option every format shares: `-mllvm` (and lld-link's
/// `/mllvm:`), `--lto-O<n>`, `--lto-adapter` and ld.lld's LTO options as
/// LLVMgold plugin options.
pub fn handle<'a>(
    arg: &str,
    argv: &mut impl Iterator<Item = &'a str>,
    state: &mut ParseState<'_>,
    pe_gnu: bool,
) -> Result<bool> {
    if state.common.lld
        && !state.macho.ld64_syntax
        && !pe_gnu
        && (arg.starts_with("--plugin-opt") || arg.starts_with("-plugin-opt"))
        && plugin_alias(arg, argv, state)?
    {
        return Ok(true);
    }
    // In a PE emulation ld.lld's `--lto-CGO<n>` is lld-link's
    // `/opt:lldltocgo=<n>`, the code-generation level; ELF's LLVMgold has
    // no such setting, and refuses it below.
    if pe_gnu
        && let Some(level) = arg
            .strip_prefix("--lto-CGO")
            .or_else(|| arg.strip_prefix("-lto-CGO"))
    {
        let level = if level.is_empty() {
            bald_args_values::required_value(argv, arg)?
        } else {
            level.strip_prefix('=').unwrap_or(level)
        };
        ensure!(
            matches!(level, "0" | "1" | "2" | "3"),
            "{arg}: invalid codegen optimization level: {level}"
        );
        state.pe.lto_tuning.codegen_level = level.parse().ok();
        return Ok(true);
    }
    let worker = if arg == "--lto-adapter" {
        Some(bald_args_values::required_value(argv, arg)?)
    } else {
        arg.strip_prefix("--lto-adapter=")
    };
    if let Some(path) = worker {
        ensure!(!path.is_empty(), "{arg}: worker path is empty");
        state.macho.lto_adapter = Some(path.into());
        state.pe.lto_adapter = Some(path.into());
        return Ok(true);
    }
    let backend = if arg == "-mllvm" || arg == "--mllvm" {
        Some(bald_args_values::required_value(argv, arg)?)
    } else {
        arg.strip_prefix("-mllvm=")
            .or_else(|| arg.strip_prefix("--mllvm="))
            .or_else(|| {
                // lld-link's `-mllvm:` too: no emulation is named `llvm:...`.
                arg.get(..7)
                    .filter(|prefix| {
                        prefix.eq_ignore_ascii_case("/mllvm:")
                            || prefix.eq_ignore_ascii_case("-mllvm:")
                    })
                    .map(|_| &arg[7..])
            })
    };
    if let Some(option) = backend {
        ensure!(
            !option.is_empty() && !option.as_bytes().contains(&0),
            "{arg}: empty or invalid LLVM option"
        );
        // LLVM's options start with `-`; lld rejects anything else, IR or not.
        ensure!(
            option.starts_with('-'),
            "{arg}: Unknown command line argument '{option}'"
        );
        state.common.llvm_options.push(option.to_owned());
        // ELF uses the linker-plugin interface; native Mach-O/PE LTO uses
        // common.llvm_options. Keep ELF aliases interleaved with -plugin-opt.
        state.elf_link.plugin_opts.push(option.to_owned());
        return Ok(true);
    }
    if let Some(level) = arg
        .strip_prefix("--lto-O")
        .or_else(|| arg.strip_prefix("-lto-O"))
    {
        let level = if level.is_empty() {
            bald_args_values::required_value(argv, arg)?
        } else {
            if state.common.lld {
                level
            } else {
                level.strip_prefix('=').unwrap_or(level)
            }
        };
        let level = bald_args_spelling::numbers::llvm_unsigned(level, 10).filter(|n| *n <= 3);
        ensure!(
            level.is_some(),
            "{arg}: LTO optimization level must be 0, 1, 2 or 3"
        );
        let level = level.unwrap();
        state
            .common
            .llvm_options
            .retain(|option| !matches!(option.as_str(), "-O0" | "-O1" | "-O2" | "-O3"));
        state.common.llvm_options.push(format!("-O{level}"));
        state.elf_link.plugin_opts.push(format!("O{level}"));
        return Ok(true);
    }
    // ld64.lld's code-generation level, which Mach-O LTO passes on; the
    // LLVM gold plugin ELF links use derives it from --lto-O.
    if let Some(level) = arg.strip_prefix("--lto-CGO")
        && state.macho.ld64_syntax
    {
        let level = level.strip_prefix('=').unwrap_or(level);
        ensure!(
            matches!(level, "0" | "1" | "2" | "3"),
            "invalid codegen optimization level for LTO: {level}"
        );
        state.macho.lto_cgo = level.parse().ok();
        return Ok(true);
    }
    let mut next = || bald_args_values::required_value(argv, arg).map(str::to_owned);
    if let Some(options) = bald_lld_lto_options::plugin_options(arg, &mut next)? {
        if pe_gnu {
            for option in &options {
                let (key, value) = option.split_once('=').unwrap_or((option, ""));
                match key {
                    "sample-profile" | "cs-profile-path" => {
                        let profile = state
                            .pe
                            .lto_tuning
                            .profiles
                            .get_or_insert_with(Default::default);
                        if key == "sample-profile" {
                            profile.sample = Some(value.into());
                        } else {
                            profile.cs_profile = Some(value.into());
                        }
                    }
                    "cs-profile-generate" => {
                        state
                            .pe
                            .lto_tuning
                            .profiles
                            .get_or_insert_with(Default::default)
                            .generate_cs = true;
                    }
                    _ => {}
                }
            }
        }
        // Mach-O LTO reads them here, and refuses what it cannot do.
        (state.macho.lld_lto).push((arg.to_owned(), options.clone()));
        state.elf_link.plugin_opts.extend(options);
        return Ok(true);
    }
    Ok(false)
}

/// ELF LLD also uses the thread spelling as the default ThinLTO job count.
/// That second reader is decimal, even though --threads itself is base zero.
/// An explicit --thinlto-jobs overrides it regardless of argument order.
pub fn validate_thread_jobs(state: &ParseState<'_>) -> Result<()> {
    if !state.common.lld || state.pe.machine.is_some() || state.macho.ld64_syntax {
        return Ok(());
    }
    let Some(value) = state.common.invalid_thread_jobs.as_deref() else {
        return Ok(());
    };
    if state
        .macho
        .lld_lto
        .iter()
        .any(|(arg, _)| arg.split('=').next() == Some("--thinlto-jobs"))
    {
        return Ok(());
    }
    anyhow::bail!("--thinlto-jobs: invalid job count: {value}")
}

/// ld.lld aliases name linker-owned artifacts rather than LLVMgold side effects.
#[cold]
fn plugin_alias<'a>(
    arg: &str,
    argv: &mut impl Iterator<Item = &'a str>,
    state: &mut ParseState<'_>,
) -> Result<bool> {
    let option = if matches!(arg, "--plugin-opt" | "-plugin-opt") {
        bald_args_values::required_value(argv, arg)?
    } else if let Some(value) = arg
        .strip_prefix("--plugin-opt=")
        .or_else(|| arg.strip_prefix("-plugin-opt="))
    {
        value
    } else {
        return Ok(false);
    };
    if let Some(path) = option.strip_prefix("time-trace=") {
        state.common.time_trace = (!path.is_empty()).then(|| path.into());
        state.common.time_trace_on = state.common.time_trace.is_some();
    } else {
        let option = match option {
            "emit-asm" => "bald-lld-emit-asm",
            "thinlto-emit-index-files" => "bald-thinlto-emit-index-files",
            other => other,
        };
        state.elf_link.push_plugin_option(option.to_owned(), true);
    }
    Ok(true)
}

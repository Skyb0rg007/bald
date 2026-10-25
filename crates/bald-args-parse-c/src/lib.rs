mod compat;
mod gold;
mod joined;
pub mod optimization;

use std::path::PathBuf;

use anyhow::{Result, bail};
use bald_args_common::{IcfArg, InputKind};
use bald_args_elf::DebugCompress;
use bald_args_macho::MachoArgs;
use bald_args_pe::PeArgs;
use bald_args_script::{
    LinkerScriptState, ScriptInputMode, apply_linker_script, load_dynamic_list,
    load_version_script, read_remap_file,
};
use bald_args_state::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputState,
    OptimizationState, ScriptState,
};
use bald_args_values::{
    check_oformat, fnv1a, parse_build_id, parse_hash_style, parse_pe_subsystem, parse_remap_rule,
    parse_section_address, parse_u64, push_defsym,
};

/// GNU ld's PowerPC options: those that tune stub layout, name symbols, or
/// turn optimizations bald does not do (or need not do) on or off are
/// accepted and change nothing; those that ask for code bald's stubs do not
/// have are refused. `Ok(false)` for any other option.
fn powerpc_option(arg: &str) -> Result<bool> {
    match arg {
        "--plt-align"
        | "--no-plt-align"
        | "--plt-localentry"
        | "--no-plt-localentry"
        | "--no-plt-static-chain"
        | "--no-plt-thread-safe"
        | "--stub-group-multi"
        | "--no-stub-group-multi"
        | "--toc-sort"
        | "--no-toc-sort"
        | "--no-multi-toc"
        | "--tls-optimize"
        | "--no-tls-optimize"
        | "--tls-get-addr-optimize"
        | "--no-tls-get-addr-optimize"
        | "--no-tls-get-addr-regsave"
        | "--toc-optimize"
        | "--no-toc-optimize"
        | "--pcrel-optimize"
        | "--no-pcrel-optimize"
        | "--inline-optimize"
        | "--no-inline-optimize"
        | "--text-reorder"
        | "--no-text-reorder"
        | "--save-restore-funcs"
        | "--emit-stub-syms"
        | "--no-emit-stub-syms"
        | "--power10-stubs"
        | "--no-power10-stubs" => Ok(true),
        s if s.starts_with("--plt-align=") || s.starts_with("--power10-stubs=") => Ok(true),
        "--plt-static-chain" => bail!(
            "--plt-static-chain is not implemented: bald's PowerPC PLT stubs do not \
             load r11, the static chain"
        ),
        "--plt-thread-safe" => bail!(
            "--plt-thread-safe is not implemented: bald's PowerPC PLT stubs are the \
             plain form; link with -z now for calls that are safe to bind concurrently"
        ),
        "--tls-get-addr-regsave" => bail!(
            "--tls-get-addr-regsave is not implemented: bald's __tls_get_addr calls \
             go through the ordinary PLT stub"
        ),
        "--no-save-restore-funcs" => bail!(
            "--no-save-restore-funcs is not implemented: bald provides the PowerPC \
             register save and restore routines a link needs"
        ),
        _ => Ok(false),
    }
}

pub struct State<'state, 'arg> {
    pub input: &'state mut InputState<'arg>,
    pub common: &'state mut CommonState,
    pub diagnostics: &'state mut DiagnosticsState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
    pub macho: &'state mut MachoArgs,
    pub optimization: &'state mut OptimizationState,
    pub pe: &'state mut PeArgs,
    pub script: &'state mut ScriptState,
}

pub fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: State<'_, 'arg>,
) -> Result<bool> {
    match arg {
        // Positional, as in ld: it decides what LINKER_VERSION writes in the
        // scripts that follow it.
        "--enable-linker-version" | "--disable-linker-version" => {
            state.script.linker_version = arg == "--enable-linker-version";
            return Ok(true);
        }
        // GNU ld: a relocatable output's group members are placed as
        // ordinary sections, and the groups dropped.
        "--force-group-allocation" => {
            state.script.force_group_allocation = true;
            return Ok(true);
        }
        "--subsystem" => {
            let value = bald_args_values::required_value(argv, arg)?;
            set_subsystem(diagnostics, state.pe, value)?;
            return Ok(true);
        }
        s if s.starts_with("--subsystem=") => {
            set_subsystem(diagnostics, state.pe, &s["--subsystem=".len()..])?;
            return Ok(true);
        }
        _ => {}
    }
    if gold::handle(
        diagnostics,
        arg,
        argv,
        gold::State {
            common: &mut *state.common,
            elf_layout: &mut *state.elf_layout,
            elf_link: &mut *state.elf_link,
        },
    )? {
        return Ok(true);
    }
    if compat::handle(arg)? {
        return Ok(true);
    }
    if optimization::handle(
        arg,
        argv,
        optimization::State {
            common: &mut *state.common,
            diagnostics: &mut *state.diagnostics,
            elf_layout: &mut *state.elf_layout,
            optimization: &mut *state.optimization,
        },
    )? {
        return Ok(true);
    }
    joined::handle(
        diagnostics,
        arg,
        argv,
        joined::State {
            input: &mut *state.input,
            common: &mut *state.common,
            elf_dynamic: &mut *state.elf_dynamic,
            elf_layout: &mut *state.elf_layout,
            elf_link: &mut *state.elf_link,
            macho: &mut *state.macho,
            script: &mut *state.script,
        },
    )
}

fn set_subsystem(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    pe: &mut PeArgs,
    value: &str,
) -> Result<()> {
    let (name, major, minor, bad_version) = parse_pe_subsystem(value)?;
    if bad_version {
        diagnostics.warn(format_args!("bad version number in -subsystem option"));
    }
    pe.subsystem = Some(name);
    // ld sets only the parts given: `windows:6` keeps the default minor.
    if let Some(major) = major {
        pe.subsystem_version.0 = major;
        pe.gnu_explicit |= bald_args_pe::explicit::SUBSYSTEM_MAJOR;
    }
    if let Some(minor) = minor {
        pe.subsystem_version.1 = minor;
        pe.gnu_explicit |= bald_args_pe::explicit::SUBSYSTEM_MINOR;
    }
    Ok(())
}

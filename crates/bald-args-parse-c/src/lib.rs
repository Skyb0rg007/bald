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
use bald_args_pe_values::mingw::set_subsystem;
use bald_args_script::{
    LinkerScriptState, ScriptInputMode, apply_linker_script, load_dynamic_list,
    load_version_script, read_remap_file,
};
use bald_args_state::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputState,
    OptimizationState, ScriptState,
};
use bald_args_values::{
    check_oformat, fnv1a, parse_hash_style, parse_remap_rule, parse_section_address, parse_u64,
    push_defsym, set_build_id,
};

/// GNU PowerPC tuning options; unsupported stub contracts are refused.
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
        | "--no-emit-stub-syms" => Ok(true),
        s if s.starts_with("--plt-align=") => Ok(true),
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
            set_subsystem(diagnostics, state.pe, value, state.common.lld)?;
            return Ok(true);
        }
        s if s.starts_with("--subsystem=") => {
            set_subsystem(
                diagnostics,
                state.pe,
                &s["--subsystem=".len()..],
                state.common.lld,
            )?;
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
    if let Some(mode) = bald_args_values::power10_stubs(arg)? {
        state.optimization.power10_stubs = mode;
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

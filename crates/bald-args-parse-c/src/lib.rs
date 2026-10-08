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
    DefsymRhs, check_oformat, fnv1a, parse_build_id, parse_defsym, parse_hash_style,
    parse_pe_subsystem, parse_remap_rule, parse_u64,
};

/// Refuse a PowerPC-only option by name.
fn powerpc_option(arg: &str) -> Result<bool> {
    bail!(
        "{arg} is not implemented: it is a PowerPC option, and bald targets \
         x86-64, aarch64 and riscv64"
    )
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
        diagnostics,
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
        arg,
        argv,
        joined::State {
            input: &mut *state.input,
            common: &mut *state.common,
            elf_dynamic: &mut *state.elf_dynamic,
            elf_layout: &mut *state.elf_layout,
            elf_link: &mut *state.elf_link,
            macho: &mut *state.macho,
            pe: &mut *state.pe,
            script: &mut *state.script,
        },
    )
}

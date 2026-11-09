mod compat;
mod gold;
mod joined;
pub mod optimization;
use anyhow::{Result, bail};
use bald_args_common::{IcfArg, InputKind};
use bald_args_elf::DebugCompress;
use bald_args_macho::MachoArgs;
use bald_args_pe::PeArgs;
use bald_args_pe_values::mingw::set_subsystem;
use bald_args_script::{load_dynamic_list, load_version_script};
use bald_args_state::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputState, OptimizationState,
    ScriptState,
};
use bald_args_values::{check_oformat, fnv1a, parse_hash_style, parse_section_address, parse_u64, push_defsym};
use std::path::PathBuf;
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
        "--toc-sort" | "--no-toc-sort" => {
            state.elf_layout.control.no_toc_sort = arg == "--no-toc-sort";
            return Ok(true);
        }
        "--split-stack-adjust-size" => {
            let value = bald_args_values::required_value(argv, arg)?;
            value.parse::<u64>().map_err(|_| anyhow::anyhow!("invalid split-stack adjustment: {value}"))?;
            return Ok(true);
        }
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
        // GNU m68k's `--got TYPE`, as `--got=TYPE`.
        "--got" => {
            let value = bald_args_values::required_value(argv, arg)?;
            return compat::handle(&format!("--got={value}"));
        }
        "--subsystem" => {
            let value = bald_args_values::required_value(argv, arg)?;
            set_subsystem(diagnostics, state.pe, value, state.common.lld)?;
            return Ok(true);
        }
        s if s.starts_with("--subsystem=") => {
            set_subsystem(diagnostics, state.pe, &s["--subsystem=".len()..], state.common.lld)?;
            return Ok(true);
        }
        _ => {}
    }
    if gold::handle(
        diagnostics,
        arg,
        argv,
        gold::State { common: &mut *state.common, elf_layout: &mut *state.elf_layout, elf_link: &mut *state.elf_link },
    )? {
        return Ok(true);
    }
    if let Some(mode) = bald_args_values::power10_stubs(arg, state.common.lld)? {
        state.optimization.power10_stubs = mode;
        return Ok(true);
    }
    if matches!(arg, "--xosegment" | "--no-xosegment") {
        state.elf_layout.xosegment = arg == "--xosegment";
        state.elf_layout.control.xosegment = state.elf_layout.xosegment;
        return Ok(true);
    }
    if compat::handle(arg)? {
        return Ok(true);
    }
    if optimization::handle(
        arg,
        argv,
        optimization::State {
            input_position: state.input.inputs.len(),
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

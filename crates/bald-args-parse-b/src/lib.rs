mod compat;
mod core;
mod layout;
mod pe;
use anyhow::{Result, bail};
use bald_args_macho::MachoArgs;
use bald_args_package_metadata::parse_package_metadata;
use bald_args_pe::PeArgs;
use bald_args_script::read_symbol_list;
use bald_args_state::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputScope, InputState,
    OptimizationState, ParseAction, SavedInputState,
};
use bald_args_values::{
    check_emulation, parse_hash_style, parse_section_address, parse_section_start, parse_unresolved, push_defsym,
};
use std::path::PathBuf;
pub struct State<'state, 'arg> {
    pub input: &'state mut InputState<'arg>,
    pub input_stack: &'state mut Vec<SavedInputState>,
    pub common: &'state mut CommonState,
    pub diagnostics: &'state mut DiagnosticsState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
    pub macho: &'state mut MachoArgs,
    pub optimization: &'state mut OptimizationState,
    pub pe: &'state mut PeArgs,
    pub warnings: &'state mut Vec<String>,
}
pub fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: State<'_, 'arg>,
) -> Result<ParseAction> {
    let action = core::handle(
        diagnostics,
        arg,
        argv,
        core::State {
            input_position: state.input.inputs.len(),
            input_group: state.input.group(),
            input: InputScope::new(&mut *state.input, &mut *state.input_stack),
            common: &mut *state.common,
            diagnostics: &mut *state.diagnostics,
            elf_dynamic: &mut *state.elf_dynamic,
            elf_layout: &mut *state.elf_layout,
            elf_link: &mut *state.elf_link,
            macho: &mut *state.macho,
            optimization: &mut *state.optimization,
            pe: &mut *state.pe,
            warnings: &mut *state.warnings,
        },
    )?;
    if !matches!(action, ParseAction::Unrecognized) {
        return Ok(action);
    }
    if compat::handle(arg, argv, &mut *state.input)? {
        return Ok(ParseAction::Handled);
    }
    if layout::handle(
        diagnostics,
        arg,
        argv,
        layout::State {
            input_position: state.input.inputs.len(),
            common: &mut *state.common,
            diagnostics: &mut *state.diagnostics,
            elf_dynamic: &mut *state.elf_dynamic,
            elf_layout: &mut *state.elf_layout,
            elf_link: &mut *state.elf_link,
            optimization: &mut *state.optimization,
        },
    )? {
        return Ok(ParseAction::Handled);
    }
    let lld = state.common.lld || state.pe.lld_link;
    Ok(if pe::handle(arg, argv, lld, &mut *state.pe)? { ParseAction::Handled } else { ParseAction::Unrecognized })
}

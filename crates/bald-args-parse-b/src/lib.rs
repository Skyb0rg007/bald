mod compat;
mod core;
mod layout;
mod pe;
use anyhow::{Result, bail};
use bald_args_elf::Magic;
use bald_args_macho::MachoArgs;
use bald_args_package_metadata::check_package_metadata;
use bald_args_pe::PeArgs;
use bald_args_script::{read_remap_file, read_symbol_list};
use bald_args_state::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputScope,
    InputState, OptimizationState, ParseAction, SavedInputState,
};
use bald_args_values::{
    check_emulation, handle_z, parse_hash_style, parse_image_address, parse_memtag_mode,
    parse_pe_alignment, parse_pe_size_pair, parse_pe_u16, parse_section_address,
    parse_section_start, parse_u64, parse_unresolved, push_defsym,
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
            input: InputScope::new(&mut *state.input, &mut *state.input_stack),
            common: &mut *state.common,
            diagnostics: &mut *state.diagnostics,
            elf_dynamic: &mut *state.elf_dynamic,
            elf_layout: &mut *state.elf_layout,
            elf_link: &mut *state.elf_link,
            macho: &mut *state.macho,
            optimization: &mut *state.optimization,
            pe: &mut *state.pe,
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
    Ok(if pe::handle(arg, argv, lld, &mut *state.pe)? {
        ParseAction::Handled
    } else {
        ParseAction::Unrecognized
    })
}

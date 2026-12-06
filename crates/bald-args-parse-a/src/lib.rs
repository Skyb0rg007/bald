mod driver;
mod elf;
mod link_mode;
mod reporting;
mod unresolved_action;
use anyhow::{Result, bail};
use bald_args_common::{Input, InputKind};
use bald_args_elf::{Bsymbolic, BuildId, SectionOrder};
use bald_args_macho::MachoArgs;
use bald_args_script::{load_dynamic_list, load_version_script, read_symbol_list};
use bald_args_state::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputState, ParseAction,
};
use bald_args_values::{
    check_input_format, parse_compress_rule, parse_orphan_handling, parse_section_address, parse_section_start,
    parse_u64, parse_unresolved,
};
use std::path::PathBuf;
pub struct State<'state, 'arg> {
    pub input: &'state mut InputState<'arg>,
    pub formats: &'state mut Vec<(usize, bool)>,
    pub common: &'state mut CommonState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub diagnostics: &'state mut DiagnosticsState,
    pub macho: &'state mut MachoArgs,
    pub pe_gnu: bool,
}

pub fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut bald_args_spelling::JoinedValues<'_, 'arg, I>,
    mut state: State<'_, 'arg>,
) -> Result<ParseAction> {
    if matches!(arg, "--help-all" | "--help-hidden") {
        return Ok(ParseAction::Print(bald_args_state::PrintRequest::DetailedHelp));
    }
    // Parse ld64 options before the generic prefixes that could also claim them.
    if (state.common.cross_driver_options || state.macho.ld64_syntax)
        && bald_args_parse_macho::handle(
            arg,
            argv,
            bald_args_parse_macho::State {
                common: &mut *state.common,
                elf_link: &mut *state.elf_link,
                macho: &mut *state.macho,
            },
        )?
    {
        return Ok(ParseAction::Handled);
    }
    if unresolved_action::apply(state.common, state.elf_link, diagnostics, state.macho.ld64_syntax, arg) {
        return Ok(ParseAction::Handled);
    }
    if link_mode::apply(&mut state, arg).map_err(anyhow::Error::msg)? {
        return Ok(ParseAction::Handled);
    }
    let action = driver::handle(
        arg,
        argv,
        driver::State {
            input: &mut *state.input,
            formats: state.formats,
            elf_link: &mut *state.elf_link,
            common: &mut *state.common,
            macho: &mut *state.macho,
            elf_dynamic: &mut *state.elf_dynamic,
        },
    )?;
    if !matches!(action, ParseAction::Unrecognized) {
        return Ok(action);
    }
    if elf::handle(
        arg,
        argv,
        elf::State {
            common: &mut *state.common,
            lib_dirs: &state.input.lib_dirs,
            diagnostics: &mut *state.diagnostics,
            elf_dynamic: &mut *state.elf_dynamic,
            elf_layout: &mut *state.elf_layout,
            elf_link: &mut *state.elf_link,
            pe_gnu: state.pe_gnu,
        },
    )? {
        return Ok(ParseAction::Handled);
    }
    Ok(
        if reporting::handle(
            diagnostics,
            arg,
            argv,
            reporting::State {
                input: &mut *state.input,
                common: &mut *state.common,
                diagnostics: &mut *state.diagnostics,
                elf_layout: &mut *state.elf_layout,
            },
        )? {
            ParseAction::Handled
        } else {
            ParseAction::Unrecognized
        },
    )
}

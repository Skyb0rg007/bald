mod compat;
mod core;
mod layout;
mod pe;

use std::path::PathBuf;

use anyhow::{Result, bail};
use bald_args_elf::Magic;
use bald_args_script::{read_remap_file, read_symbol_list};
use bald_args_state::{ParseAction, ParseState};
use bald_args_values::{
    DefsymRhs, check_emulation, check_package_metadata, handle_z, parse_address, parse_defsym,
    parse_hash_style, parse_memtag_mode, parse_pe_alignment, parse_pe_size_pair, parse_pe_u16,
    parse_section_start, parse_u64, parse_unresolved,
};

pub fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: &mut ParseState<'arg>,
) -> Result<ParseAction> {
    let action = core::handle(diagnostics, arg, argv, state)?;
    if !matches!(action, ParseAction::Unrecognized) {
        return Ok(action);
    }
    if compat::handle(arg, argv, state)? {
        return Ok(ParseAction::Handled);
    }
    if layout::handle(diagnostics, arg, argv, state)? {
        return Ok(ParseAction::Handled);
    }
    Ok(if pe::handle(arg, argv, state)? {
        ParseAction::Handled
    } else {
        ParseAction::Unrecognized
    })
}

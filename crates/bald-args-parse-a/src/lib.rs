mod driver;
mod elf;
mod macho;
mod reporting;

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use bald_args_common::{Input, InputKind};
use bald_args_elf::{Bsymbolic, BuildId, Magic, SectionOrder, UndefAction};
use bald_args_script::{load_dynamic_list, load_version_script, note_aux_file, read_symbol_list};
use bald_args_state::{ParseAction, ParseState};
use bald_args_values::{
    check_input_format, fnv1a, parse_address, parse_compress_rule, parse_dylib_version,
    parse_macho_platform, parse_orphan_handling, parse_prot, parse_section_start, parse_u64,
    parse_unresolved,
};

pub fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: &mut ParseState<'arg>,
) -> Result<ParseAction> {
    let action = driver::handle(arg, argv, state)?;
    if !matches!(action, ParseAction::Unrecognized) {
        return Ok(action);
    }
    if macho::handle(arg, argv, state)? {
        return Ok(ParseAction::Handled);
    }
    if elf::handle(arg, argv, state)? {
        return Ok(ParseAction::Handled);
    }
    Ok(if reporting::handle(diagnostics, arg, argv, state)? {
        ParseAction::Handled
    } else {
        ParseAction::Unrecognized
    })
}

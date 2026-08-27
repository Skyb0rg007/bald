mod driver;
mod elf;
mod macho;
mod reporting;

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use bald_args_common::{Input, InputKind};
use bald_args_elf::{Bsymbolic, BuildId, Magic, SectionOrder, UndefAction};
use bald_args_script::*;
use bald_args_state::ParseState;
use bald_args_values::*;

pub fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: &mut ParseState<'arg>,
) -> Result<bool> {
    if driver::handle(arg, argv, state)? {
        return Ok(true);
    }
    if macho::handle(arg, argv, state)? {
        return Ok(true);
    }
    if elf::handle(arg, argv, state)? {
        return Ok(true);
    }
    reporting::handle(diagnostics, arg, argv, state)
}

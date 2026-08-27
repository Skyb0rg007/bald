mod compat;
mod core;
mod layout;
mod pe;

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use bald_args_elf::Magic;
use bald_args_script::*;
use bald_args_state::ParseState;
use bald_args_values::*;

pub fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: &mut ParseState<'arg>,
) -> Result<bool> {
    if core::handle(diagnostics, arg, argv, state)? {
        return Ok(true);
    }
    if compat::handle(arg, argv, state)? {
        return Ok(true);
    }
    if layout::handle(diagnostics, arg, argv, state)? {
        return Ok(true);
    }
    pe::handle(arg, argv, state)
}

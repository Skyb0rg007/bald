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

pub fn handle<I: Iterator<Item = &'static str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &'static str,
    argv: &mut I,
    state: &mut ParseState,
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

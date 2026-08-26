mod compat;
mod core;
mod layout;
mod pe;

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use bald_args_script::*;
use bald_args_state::ParseState;
use bald_args_types::*;
use bald_args_values::*;

pub fn handle<I: Iterator<Item = &'static str>>(
    arg: &'static str,
    argv: &mut I,
    state: &mut ParseState,
) -> Result<bool> {
    if core::handle(arg, argv, state)? {
        return Ok(true);
    }
    if compat::handle(arg, argv, state)? {
        return Ok(true);
    }
    if layout::handle(arg, argv, state)? {
        return Ok(true);
    }
    pe::handle(arg, argv, state)
}

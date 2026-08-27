mod compat;
mod gold;
mod joined;
mod optimization;

use std::path::PathBuf;

use anyhow::{Result, bail};
use bald_args_common::{IcfArg, Input, InputKind};
use bald_args_elf::DebugCompress;
use bald_args_script::*;
use bald_args_state::ParseState;
use bald_args_values::*;

pub fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: &mut ParseState<'arg>,
) -> Result<bool> {
    if gold::handle(diagnostics, arg, argv, state)? {
        return Ok(true);
    }
    if compat::handle(arg, argv, state)? {
        return Ok(true);
    }
    if optimization::handle(diagnostics, arg, argv, state)? {
        return Ok(true);
    }
    joined::handle(arg, argv, state)
}

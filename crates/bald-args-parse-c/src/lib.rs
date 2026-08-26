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

pub fn handle<I: Iterator<Item = &'static str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &'static str,
    argv: &mut I,
    state: &mut ParseState,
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

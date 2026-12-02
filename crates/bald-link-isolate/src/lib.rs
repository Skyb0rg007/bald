use bald_env::isolated::{Request, Target};
use bald_error::ResultExt as _;
use bald_error_core::{ErrorKind, Result};
use bald_link_api::LinkOptions;
use std::ffi::OsStr;
use std::io::Write;
use std::process::{Command, Stdio};

mod child;

/// Run one library link: in a separate Bald executable when `options` asks
/// for one, otherwise `embedded`, given `argv` as the command line passes it.
/// Arguments that are not UTF-8 use the command line's typed transport;
/// ordinary arguments are borrowed as they are.
pub fn run(
    argv: &[&OsStr],
    options: &LinkOptions,
    target: Target,
    embedded: impl FnOnce(&[&str]) -> Result<()>,
) -> Result<()> {
    if let Some(path) = options.isolated_linker() {
        let program = options.program().map(OsStr::to_owned).or_else(|| std::env::args_os().next());
        return link(
            argv,
            path,
            Request { target, maximum: options.max_threads(), program: Some(program.unwrap_or_default()) },
        );
    }
    in_process(argv, embedded)
}

/// Carry the typed output format through the isolated process boundary.
pub fn run_typed(
    argv: &[&OsStr],
    options: &LinkOptions,
    target: Target,
    embedded: impl FnOnce(&[&str]) -> Result<()>,
) -> Result<()> {
    if let Some(path) = options.isolated_linker() {
        return link(argv, path, Request { target, maximum: options.max_threads(), program: None });
    }
    in_process(argv, embedded)
}

fn in_process(argv: &[&OsStr], embedded: impl FnOnce(&[&str]) -> Result<()>) -> Result<()> {
    if let Some(text) = argv.iter().map(|arg| arg.to_str()).collect::<Option<Vec<&str>>>() {
        return embedded(&text);
    }
    native(argv, embedded)
}

#[cold]
fn native(argv: &[&OsStr], embedded: impl FnOnce(&[&str]) -> Result<()>) -> Result<()> {
    let text = bald_native_argv::transport(argv.iter().map(|&arg| arg.to_owned()).collect())
        .map_err(|message| bald_error::message(ErrorKind::InvalidInvocation, message))?;
    embedded(&text.iter().map(String::as_str).collect::<Vec<&str>>())
}

fn link(args: &[&OsStr], path: &std::path::Path, request: Request) -> Result<()> {
    let mut command = Command::new(path);
    request.send(&mut command);
    let output =
        command.args(args).stdin(Stdio::null()).stdout(Stdio::inherit()).output().with_kind(ErrorKind::Environment)?;
    if !output.status.success() {
        return Err(child::failure(path, output.status, &output.stderr));
    }
    std::io::stderr().lock().write_all(&output.stderr).with_kind(ErrorKind::Environment)
}

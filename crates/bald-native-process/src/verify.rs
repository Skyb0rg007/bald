//! Test-only output checking (`BALD_INTERNAL_VERIFY_OUTPUT`).
//!
//! The link runs unchanged in a child process, so the output is complete,
//! teardown included, before anything reads it. After a successful link the
//! verifier gets `-- ARGV0 ARGS...`, finds the output from the command line
//! and checks it; its failure fails the link. A signal sent to this process
//! does not reach the child, so tests that interrupt a link see the child
//! finish.

use std::{
    ffi::OsString,
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Command, ExitStatus, exit},
};

/// Link in a child, then verify its output. Never returns.
pub(crate) fn link_then_verify(verifier: &OsString) -> ! {
    let mut args = std::env::args_os();
    let program = args.next().unwrap_or_default();
    let args: Vec<OsString> = args.collect();
    let linked = std::env::current_exe().and_then(|exe| {
        Command::new(exe)
            .arg0(&program)
            .args(&args)
            .env_remove(bald_env::VERIFY_OUTPUT)
            .status()
    });
    match linked {
        Ok(status) if status.success() => {}
        Ok(status) => exit(exit_code(status)),
        Err(error) => {
            eprintln!("bald: cannot run the link to verify its output: {error}");
            exit(1);
        }
    }
    match Command::new(verifier)
        .arg("--")
        .arg(&program)
        .args(&args)
        .status()
    {
        Ok(status) if status.success() => exit(0),
        Ok(status) => {
            eprintln!(
                "bald: {} rejected the output ({status})",
                verifier.to_string_lossy()
            );
            exit(exit_code(status).max(1));
        }
        Err(error) => {
            eprintln!(
                "bald: cannot run output verifier {}: {error}",
                verifier.to_string_lossy()
            );
            exit(1);
        }
    }
}

/// A child's exit code, with a signal reported as a shell does (128 + N).
fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

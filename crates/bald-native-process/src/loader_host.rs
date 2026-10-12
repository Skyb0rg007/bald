//! Replace a static one-shot process when it first needs a shared plugin.
use anyhow::{Context, Result, ensure};
use std::os::unix::process::CommandExt;

pub(crate) fn exec() -> Result<()> {
    let current = std::env::current_exe().context("locating static linker executable")?;
    let host = current.with_file_name("bald-dynamic");
    ensure!(
        host != current,
        "dynamic loader companion must not be statically linked"
    );
    let mut arguments = std::env::args_os();
    let program = arguments.next();
    let mut command = std::process::Command::new(&host);
    command.args(arguments);
    if let Some(program) = program {
        command.arg0(program);
    }
    // exec preserves the process group, inherited stdio and parent-death signal.
    // It also keeps the original PID when invoked from a Linux worker thread.
    // The fork completion pipe is close-on-exec: its parent falls back to
    // waitpid and receives this host's exit status after the output is ready.
    Err(command.exec()).with_context(|| {
        format!(
            "cannot execute dynamic plugin host {}; install it beside bald",
            host.display()
        )
    })
}

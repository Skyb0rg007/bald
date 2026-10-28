//! Recoverable ELF errors under --noinhibit-exec.
use bald_args_diagnostics::Diagnostics;
#[cold]
#[inline(never)]
pub fn report(
    diagnostics: Option<&Diagnostics>,
    lld: bool,
    error: anyhow::Error,
) -> anyhow::Result<()> {
    let Some(diagnostics) = diagnostics else {
        return Err(error);
    };
    if lld {
        diagnostics.warn(format_args!("{error}"));
    } else {
        eprintln!("bald: error: {error} (--noinhibit-exec: writing the output anyway)");
    }
    Ok(())
}

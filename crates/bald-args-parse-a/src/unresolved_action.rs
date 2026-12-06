use bald_args_diagnostics::Diagnostics;
use bald_args_state::{CommonState, ElfLinkState};
use bald_args_unresolved::Severity;

fn keep_output(link: &mut ElfLinkState, diagnostics: &Diagnostics) {
    link.unresolved_diagnostics.retain_output();
    diagnostics.allow_recovered_errors();
}

/// Apply canonical diagnostic options. GNU tracks severity separately from forced output.
pub fn apply(
    common: &mut CommonState,
    link: &mut ElfLinkState,
    diagnostics: &Diagnostics,
    ld64: bool,
    flag: &str,
) -> bool {
    match flag {
        "--warn-unresolved-symbols" => link.unresolved_diagnostics.severity = Severity::Warning,
        "--error-unresolved-symbols" => link.unresolved_diagnostics.severity = Severity::Error,
        "--noinhibit-exec" | "--noinhibit_exec" if !common.mode.lld() || flag == "--noinhibit-exec" => {
            keep_output(link, diagnostics);
        }
        "-w" | "--no-warnings" => {
            if !ld64 || !diagnostics.warnings_are_errors() {
                diagnostics.silence();
            }
            common.no_warnings = diagnostics.silenced();
            if !common.mode.lld() && !ld64 {
                keep_output(link, diagnostics);
            }
        }
        "--fatal-warnings" => {
            if !common.mode.lld() && !common.fatal_warnings {
                diagnostics.begin_fatal_warnings();
            }
            common.fatal_warnings = true;
        }
        "--no-fatal-warnings" => common.fatal_warnings = false,
        _ => return false,
    }
    true
}

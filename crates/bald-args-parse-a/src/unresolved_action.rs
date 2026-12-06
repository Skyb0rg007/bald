use bald_args_diagnostics::Diagnostics;
use bald_args_elf::UndefAction;
use bald_args_state::{CommonState, ElfLinkState};

fn keep_output(link: &mut ElfLinkState, diagnostics: &Diagnostics, lld: bool) {
    link.noinhibit_exec = true;
    if lld || link.undef_action != UndefAction::Warn {
        link.undef_action = UndefAction::ReportOnly;
    }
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
        "--warn-unresolved-symbols" => {
            if !common.lld || !link.noinhibit_exec {
                link.undef_action = UndefAction::Warn;
            }
        }
        "--error-unresolved-symbols" => {
            link.undef_action = if link.noinhibit_exec { UndefAction::ReportOnly } else { UndefAction::Fail };
        }
        "--noinhibit-exec" | "--noinhibit_exec" if !common.lld || flag == "--noinhibit-exec" => {
            keep_output(link, diagnostics, common.lld);
        }
        "-w" | "--no-warnings" => {
            if !ld64 || !diagnostics.warnings_are_errors() {
                diagnostics.silence();
            }
            common.no_warnings = diagnostics.silenced();
            if !common.lld && !ld64 {
                keep_output(link, diagnostics, false);
            }
        }
        "--fatal-warnings" => {
            if !common.lld && !common.fatal_warnings {
                diagnostics.begin_fatal_warnings();
            }
            common.fatal_warnings = true;
        }
        "--no-fatal-warnings" => common.fatal_warnings = false,
        _ => return false,
    }
    true
}

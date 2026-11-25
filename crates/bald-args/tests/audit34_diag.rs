//! Round-34 DIAG audit: options LLD accepts and ignores.

use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parse_as(program: &str, options: &[&'static str]) -> bald_args_elf::DiagnosticsArgs {
    let argv = options.iter().copied().chain(["a.o"]);
    let ControlFlow::Continue(args) =
        parse_with_diagnostics_and_program(&Diagnostics::default(), argv, Some(OsStr::new(program))).unwrap()
    else {
        panic!("expected a link")
    };
    args.elf.diagnostics
}

/// Severity: rejection (ld.lld mode, under `--fatal-warnings`).
/// Reference: LLD 23 accepts `--warn-execstack` and `--warn-shared-textrel`
/// and ignores them; bald as ld.lld turned on GNU ld's executable-stack and
/// DT_TEXTREL warnings for them (see `crates/bald/tests/elf_options_output/accept_reject_warn.rs`).
/// Offending code: `crates/bald-args-parse-a/src/elf.rs` (the two arms had no `state.common.lld` gate).
#[test]
fn lld_ignores_gnu_warn_execstack_and_warn_shared_textrel() {
    let plain = parse_as("ld.lld", &[]);
    let given = parse_as("ld.lld", &["--warn-execstack", "--warn-shared-textrel"]);
    assert_eq!(given.warn_execstack, plain.warn_execstack);
    assert_eq!(given.warn_execstack_explicit, plain.warn_execstack_explicit);
    assert_eq!(given.warn_textrel, plain.warn_textrel);
    let gnu = parse_as("ld", &["--warn-execstack", "--warn-shared-textrel"]);
    assert!(gnu.warn_execstack_explicit);
    assert_eq!(gnu.warn_textrel, Some(true));
}

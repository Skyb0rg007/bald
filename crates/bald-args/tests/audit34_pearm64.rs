//! Audit 34 (PEARM64): lld-link options found while auditing ARM64 PE
//! images against lld-link 23.
use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn lld_link<'a>(argv: &[&'a str]) -> Args<'a> {
    match parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.iter().copied(),
        Some(OsStr::new("lld-link")),
    ) {
        Ok(ControlFlow::Continue(args)) => args,
        Ok(ControlFlow::Break(_)) => panic!("unexpected print request"),
        Err(error) => panic!("{error}"),
    }
}

fn guard(argv: &[&str]) -> (bool, bool, bool) {
    let args = lld_link(argv);
    (args.pe.guard_cf, args.pe.guard_longjmp, args.pe.guard_ehcont)
}

/// Severity: wrong-output (load-config `GuardFlags`, CFG tables).
/// Reference: lld-link 23 (and 18) read only the last `/guard:` option
/// (`args.getLastArg(OPT_guard)`), each starting from guard off.
/// Repro: ARM64 `cf.obj` (`clang -Xclang -cfguard`) with a
/// `_load_config_used`: `lld-link /guard:cf /guard:ehcont` gives
/// `GuardFlags` 0x400500 (no CF_LONGJUMP_TABLE_PRESENT), `/guard:ehcont
/// /guard:cf` 0x10500, `/guard:cf /guard:nolongjmp` and `/guard:cf
/// /guard:noehcont` 0x100 (guard off); bald accumulated every `/guard:`
/// (0x410500, 0x410500, 0x500, 0x10500).
/// Offender: crates/bald-args-pe-options/src/pe.rs `"guard"` arm.
#[test]
fn a34_pearm64_01_only_the_last_guard_option_counts() {
    assert_eq!(guard(&["/guard:cf", "/guard:ehcont", "a.obj"]), (true, false, true));
    assert_eq!(guard(&["/guard:ehcont", "/guard:cf", "a.obj"]), (true, true, false));
    assert_eq!(guard(&["/guard:cf", "/guard:nolongjmp", "a.obj"]), (false, false, false));
    assert_eq!(guard(&["/guard:cf", "/guard:noehcont", "a.obj"]), (false, false, false));
    assert_eq!(guard(&["/guard:cf,ehcont", "a.obj"]), (true, true, true));
}

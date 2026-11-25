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

/// lld-link 23 (and 18) read only the last `/guard:` option
/// (`args.getLastArg(OPT_guard)`), each starting from guard off.
#[test]
fn a34_pearm64_01_only_the_last_guard_option_counts() {
    assert_eq!(guard(&["/guard:cf", "/guard:ehcont", "a.obj"]), (true, false, true));
    assert_eq!(guard(&["/guard:ehcont", "/guard:cf", "a.obj"]), (true, true, false));
    assert_eq!(guard(&["/guard:cf", "/guard:nolongjmp", "a.obj"]), (false, false, false));
    assert_eq!(guard(&["/guard:cf", "/guard:noehcont", "a.obj"]), (false, false, false));
    assert_eq!(guard(&["/guard:cf,ehcont", "a.obj"]), (true, true, true));
}

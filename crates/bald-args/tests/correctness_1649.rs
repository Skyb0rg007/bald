use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;

#[test]
fn architecture_selector_reaches_gnu_compat_handler() {
    for program in ["ld", "x86_64-w64-mingw32-ld"] {
        for options in [
            vec!["-A", "i386:x86-64", "a.o"],
            vec!["-Ai386:x86-64", "a.o"],
        ] {
            assert!(
                parse_with_diagnostics_and_program(
                    &Diagnostics::default(),
                    options.clone().into_iter(),
                    Some(OsStr::new(program)),
                )
                .map_err(|e| eprintln!("{options:?}: {e:?}"))
                .is_ok(),
                "{program}"
            );
        }
    }
}

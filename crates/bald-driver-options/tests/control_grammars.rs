use bald_driver_options::scan::{controls_for_program, take_personality};
use std::ffi::OsStr;

#[test]
fn early_controls_follow_the_mingw_operand_grammar() {
    for program in ["ld.lld", "x86_64-w64-mingw32-ld"] {
        for flag in ["--stack", "--file-alignment", "--output-def", "-subsystem"] {
            let args = ["-m", "i386pep", flag, "--personality=invalid", "--personality=gnu"];
            let mut owned = args.to_vec();
            assert_eq!(take_personality(Some(OsStr::new(program)), &mut owned).unwrap(), Some(false));
            assert!(owned.contains(&"--personality=invalid"));
            let controls =
                controls_for_program(Some(OsStr::new(program)), &args, |arg| arg.starts_with("--personality="))
                    .collect::<Vec<_>>();
            assert_eq!(controls, ["--personality=gnu"], "{program} {flag}");
        }
    }
}

#[test]
fn an_emulation_operand_does_not_select_the_mingw_grammar() {
    let args = ["-o", "-mi386pep", "--color-diagnostics=always"];
    let controls =
        controls_for_program(Some(OsStr::new("ld")), &args, |arg| arg.starts_with("--color-")).collect::<Vec<_>>();
    assert_eq!(controls, ["--color-diagnostics=always"]);
}

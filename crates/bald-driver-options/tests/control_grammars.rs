use bald_driver_options::Driver;
use bald_driver_options::scan::{Options, chroot_args, controls_for_program, is_wasm_invocation};
use std::ffi::OsStr;

#[test]
fn early_controls_follow_the_mingw_operand_grammar() {
    for program in ["ld.lld", "x86_64-w64-mingw32-ld"] {
        for flag in ["--stack", "--file-alignment", "--output-def", "-subsystem"] {
            let args = ["-m", "i386pep", flag, "--chroot=literal", "--chroot=actual"];
            let controls = controls_for_program(Some(OsStr::new(program)), &args, |arg| arg.starts_with("--chroot="))
                .collect::<Vec<_>>();
            assert_eq!(controls, ["--chroot=actual"], "{program} {flag}");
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

#[test]
fn native_compatibility_operands_cannot_select_another_driver() {
    for program in ["bald", "ld"] {
        for flag in [
            "--thread-count-initial",
            "-icf-iterations",
            "--time-trace-file",
            "--symbol-ordering-file",
            "-base-file",
            "-mllvm",
            "-opt-remarks-filename",
        ] {
            let program = Some(OsStr::new(program));
            assert!(!is_wasm_invocation(&[flag, "-mwasm32"], program), "{flag}");
            assert!(is_wasm_invocation(&[flag, "-mwasm32", "-mwasm32"], program), "{flag}");
            let roots = chroot_args(program, &[flag, "--chroot=literal", "--chroot=actual"]).collect::<Vec<_>>();
            assert_eq!(roots, ["--chroot=actual"], "{flag}");
        }
    }
}

#[test]
fn configured_gnu_pe_drivers_skip_their_one_dash_long_operands() {
    let program = Some(OsStr::new("x86_64-w64-mingw32-ld"));
    for option in ["-heap", "-output-def", "-file-alignment", "-out-implib"] {
        assert!(!is_wasm_invocation(&[option, "-mwasm32"], program), "{option}");
    }
    for program in ["bald", "ld"] {
        let args = ["-m", "i386pep", "-output-def", "-mwasm32"];
        assert!(!is_wasm_invocation(&args, Some(OsStr::new(program))), "{program}");
    }
}

#[test]
fn an_explicit_native_driver_cannot_be_replaced_by_a_wasm_emulation() {
    for program in ["ld.lld", "lld-link", "ld64.lld"] {
        for args in [&["-mwasm32"][..], &["-m", "wasm64"], &["-flavor", "wasm"]] {
            assert!(!is_wasm_invocation(args, Some(OsStr::new(program))), "{program} {args:?}");
        }
    }
    assert!(is_wasm_invocation(&["-mwasm32"], Some(OsStr::new("bald"))));
    assert!(is_wasm_invocation(&[], Some(OsStr::new("wasm-ld"))));
}

#[test]
fn gnu_optional_values_and_short_prefixes_keep_their_own_grammar() {
    for driver in [Driver::Gnu, Driver::GnuPe] {
        for flag in ["--threads", "-threads", "--shuffle-sections", "-shuffle-sections"] {
            let args = [flag, "--chroot=actual"];
            let tokens = Options::new(&args, driver).map(|(arg, _)| arg).collect::<Vec<_>>();
            assert_eq!(tokens, args, "{driver:?} {flag}");
        }
        let args = ["--time-trace-file=chosen", "--chroot=actual"];
        assert_eq!(Options::new(&args, driver).count(), 2);
    }
    let args = ["-heap", "--chroot=actual"];
    assert_eq!(Options::new(&args, Driver::Gnu).count(), 2, "GNU ELF reads -h eap");
    assert_eq!(Options::new(&args, Driver::GnuPe).count(), 1, "GNU PE reads -heap VALUE");
    let args = ["-debug", "--chroot=actual"];
    assert_eq!(Options::new(&args, Driver::Native).count(), 2, "native COFF -debug is a flag");
    let args = ["--ignore-auto-link-option", "--chroot=actual"];
    assert_eq!(Options::new(&args, Driver::Gnu).count(), 2, "Mach-O-only arities do not apply to GNU ELF");
}

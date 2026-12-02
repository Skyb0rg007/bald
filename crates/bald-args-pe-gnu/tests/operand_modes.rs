use bald_args_pe_gnu::emulation;
use std::ffi::OsStr;

#[test]
fn configured_pe_drivers_do_not_read_emulations_from_their_long_option_values() {
    let program = Some(OsStr::new("x86_64-w64-mingw32-ld"));
    for option in ["-heap", "-output-def", "-out-implib", "-file-alignment"] {
        assert!(emulation(program, &[option, "-mwasm32"], false, None), "{option}");
        assert!(emulation(program, &[option, "-melf_x86_64"], false, None), "{option}");
        assert!(!emulation(program, &[option, "-mwasm32", "-m", "elf_x86_64"], false, None), "{option}");
    }
    for args in [
        vec!["-major-image-version", "1"],
        vec!["-minor-image-version", "2"],
        vec!["-major-image-version=1"],
        vec!["-minor-image-version=2"],
        vec!["-mllvm", "-mi386pep"],
    ] {
        assert!(emulation(program, &args, false, None), "{args:?}");
    }
    for program in ["bald", "ld"] {
        for value in ["-mwasm32", "-melf_x86_64"] {
            assert!(
                emulation(Some(OsStr::new(program)), &["-m", "i386pep", "-output-def", value], false, None),
                "{program} {value}"
            );
        }
    }
}

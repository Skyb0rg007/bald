use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;

#[test]
fn lld_text_segment_options_fail_without_parsing_an_address() {
    for option in [
        "-Ttext-segment=0x400000",
        "-Ttext-segment",
        "-Ttext-segment=garbage",
    ] {
        let error = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            [option, "0x400000", "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        )
        .err()
        .expect("option should fail");
        assert!(error.to_string().contains("Use --image-base"), "{error:#}");
    }
}

#[test]
fn lld_other_segment_spellings_name_scripts() {
    for option in [
        "-Trodata-segment",
        "-Tldata-segment",
        "-Trodata-segment=0x400000",
        "-Tldata-segment=0x400000",
    ] {
        let error = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            [option, "0x400000", "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        )
        .err()
        .expect("option should fail");
        assert!(
            error.to_string().contains("cannot read linker script"),
            "{error:#}"
        );
    }
}

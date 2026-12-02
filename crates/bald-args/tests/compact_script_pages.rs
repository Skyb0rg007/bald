use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn compact_lld_common_page_size_is_finalized_after_script_option_ordering() {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("pages.ld");
    std::fs::write(&script, "SECTIONS { .text : { *(.text) } psz = CONSTANT(COMMONPAGESIZE); }").unwrap();
    let script = script.to_str().unwrap();
    for program in ["ld.bfd", "ld.lld"] {
        for magic in ["-n", "-N"] {
            for before in [false, true] {
                let mut words = vec!["-z", "common-page-size=8192"];
                if before {
                    words.push(magic);
                }
                words.extend(["-T", script]);
                if !before {
                    words.push(magic);
                }
                words.push("input.o");
                let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                    &Diagnostics::default(),
                    words.into_iter(),
                    Some(OsStr::new(program)),
                )
                .unwrap() else {
                    panic!("expected arguments")
                };
                assert_eq!(
                    args.elf.script.script_sections.as_ref().unwrap().common_page_size(),
                    if program == "ld.lld" { 1 } else { 8192 }
                );
            }
        }
    }
}

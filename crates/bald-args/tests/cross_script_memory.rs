use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn explicit_scripts_share_canonical_regions_before_standalone_alias_parsing() {
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("first.ld");
    let second = directory.path().join("second.ld");
    std::fs::write(
        &first,
        "MEMORY { ram : ORIGIN = 0x400000, LENGTH = 0x10000 }",
    )
    .unwrap();
    for (body, gnu_ok, lld_ok) in [
        ("REGION_ALIAS(\"alias\", \"ram\")", true, true),
        (
            "MEMORY { ram : ORIGIN = 0x500000, LENGTH = 0x20000 }",
            true,
            false,
        ),
        ("REGION_ALIAS(\"ram\", \"ram\")", false, false),
        (
            "REGION_ALIAS(\"a\", \"ram\") REGION_ALIAS(\"a\", \"ram\")",
            false,
            false,
        ),
        (
            "REGION_ALIAS(\"a\", \"ram\") MEMORY { a : ORIGIN = 0x500000, LENGTH = 0x20000 }",
            true,
            false,
        ),
    ] {
        std::fs::write(&second, body).unwrap();
        for (program, valid) in [("ld", gnu_ok), ("ld.lld", lld_ok)] {
            let result = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                [
                    "-T",
                    first.to_str().unwrap(),
                    "-T",
                    second.to_str().unwrap(),
                    "input.o",
                ]
                .into_iter(),
                Some(OsStr::new(program)),
            );
            if valid {
                let ControlFlow::Continue(args) = result.unwrap() else {
                    panic!("print result")
                };
                let sections = args.elf.script.script_sections.as_ref().unwrap();
                assert_eq!(sections.regions().len(), 1);
            } else {
                assert!(result.is_err(), "{program}: {body}");
            }
        }
    }
}

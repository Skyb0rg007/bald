use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn directive_only_scripts_do_not_claim_a_sections_command() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first.ld");
    let inner = temp.path().join("inner.ld");
    std::fs::write(
        &inner,
        "OUTPUT(second) INPUT(entry.o) SECTIONS { . = 0x400000; .text : { *(.text) } }",
    )
    .unwrap();
    for program in ["ld", "ld.lld"] {
        for text in [
            "",
            "OUTPUT(first)",
            "ENTRY(_start)",
            "SEARCH_DIR(/custom)",
            "marker = 9;",
            "SECTIONS {}",
        ] {
            std::fs::write(&first, text).unwrap();
            let argv = ["-T", first.to_str().unwrap(), "-T", inner.to_str().unwrap()];
            let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                argv.into_iter(),
                Some(OsStr::new(program)),
            )
            .unwrap_or_else(|error| panic!("{program} {text}: {error}")) else {
                panic!("expected a link");
            };
            let expected = if text == "OUTPUT(first)" {
                "first"
            } else {
                "second"
            };
            assert_eq!(
                args.common.output,
                std::path::Path::new(expected),
                "{program} {text}"
            );
            let sections = args.elf.script.script_sections.as_ref().unwrap();
            assert!(sections.inserts.is_empty(), "{program} {text}");
            if text == "marker = 9;" {
                assert!(
                    sections
                        .effective_assignments()
                        .any(|assign| assign.name == "marker"
                            && matches!(assign.expr, bald_script_expr::Expr::Num(9)))
                );
            }
            assert!(
                sections.commands().iter().any(|command| command
                    .output()
                    .is_some_and(|output| output.name == ".text")),
                "{program} {text}"
            );
        }
    }
}

use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::{ffi::OsStr, ops::ControlFlow};

fn selected(program: &str, args: &[&str]) -> (Option<String>, u64) {
    let diagnostics = Diagnostics::default();
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &diagnostics,
        args.iter().copied(),
        Some(OsStr::new(program)),
    )
    .unwrap() else {
        panic!("unexpected print request")
    };
    (args.elf.layout.package_metadata, diagnostics.warnings())
}

#[test]
fn frontend_scalar_policy_and_replacement_order() {
    for payload in ["42", "\"app\"", "null", "true", "false", " \t42\r\n"] {
        let joined = format!("--package-metadata={payload}");
        assert_eq!(selected("ld", &[&joined, "a.o"]), (None, 1));
        assert_eq!(
            selected("ld.lld", &[&joined, "a.o"]),
            (Some(payload.into()), 0)
        );
        assert!(
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                ["--package-metadata", payload, "a.o"].into_iter(),
                Some(OsStr::new("ld.lld")),
            )
            .is_err()
        );
    }
    assert_eq!(
        selected(
            "ld",
            &["--package-metadata={}", "--package-metadata=42", "a.o"]
        ),
        (None, 1)
    );
    assert_eq!(
        selected(
            "ld",
            &["--package-metadata=42", "--package-metadata=[]", "a.o"]
        ),
        (Some("[]".into()), 1)
    );
    assert_eq!(
        selected(
            "ld",
            &["--package-metadata={}", "--package-metadata", "a.o"]
        ),
        (None, 0)
    );
    for program in ["ld", "ld.lld"] {
        for depth in [65, 100, 256] {
            let payload = format!("{}0{}", "{\"x\":".repeat(depth), "}".repeat(depth));
            let joined = format!("--package-metadata={payload}");
            assert_eq!(selected(program, &[&joined, "a.o"]), (Some(payload), 0));
        }
    }
}

#[test]
fn frontend_invalid_metadata_and_fatal_warnings() {
    for payload in ["build=release", "[1,]", r#"{"x":"\ud800"}"#, "[1e9999]"] {
        let joined = format!("--package-metadata={payload}");
        assert_eq!(
            selected("ld", &["--package-metadata={}", &joined, "a.o"]),
            (None, 1)
        );
        assert_eq!(
            selected("ld.lld", &["--package-metadata={}", &joined, "a.o"]),
            (Some(payload.into()), 0)
        );
    }
}

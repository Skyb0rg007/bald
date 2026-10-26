use bald_script_parse::parse_linking_for;

#[test]
fn architecture_token_boundaries_and_frontend_state() {
    for lld in [false, true] {
        for text in [
            "i386:x86-64 /* ) */",
            "/* ) */ i386:x86-64",
            "\"i386:x86-64\"",
            "i386:x86-64 # )\n",
        ] {
            let script =
                parse_linking_for(&format!("OUTPUT_ARCH({text})"), None, false, lld).unwrap();
            assert!(script.target_constraints.is_empty());
            assert_eq!(
                script.output_arch.as_deref(),
                (!lld).then_some("i386:x86-64")
            );
        }
        assert!(parse_linking_for("OUTPUT_ARCH(i386:x86-64", None, false, lld).is_err());
    }
    let script = parse_linking_for(
        "OUTPUT_ARCH(i386) OUTPUT_ARCH(i386:x86-64)",
        None,
        false,
        false,
    )
    .unwrap();
    assert_eq!(script.output_arch.as_deref(), Some("i386:x86-64"));
    for text in [
        "OUTPUT_ARCH(fake-x86-64)",
        "OUTPUT_ARCH(i386:x86-64-junk)",
        "OUTPUT_ARCH(garbage) OUTPUT_ARCH(i386:x86-64)",
    ] {
        assert!(parse_linking_for(text, None, false, false).is_err());
        assert!(
            parse_linking_for(text, None, false, true)
                .unwrap()
                .output_arch
                .is_none()
        );
    }
    assert!(parse_linking_for("OUTPUT_ARCH() OUTPUT_ARCH(foo bar)", None, false, true).is_ok());
}

#[test]
fn lld_ignores_quoted_non_utf8_architecture_bytes() {
    assert!(
        bald_script_parse::parse_linking_bytes_for(b"OUTPUT_ARCH(\"raw-\xff\")", None, false, true)
            .is_ok()
    );
}

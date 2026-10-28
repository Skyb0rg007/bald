use bald_wasm_args::parse;

#[test]
fn switches_without_values_reject_equals_arguments() {
    for flag in [
        "--gc-sections",
        "--strip-all",
        "--allow-undefined",
        "--no-entry",
        "--export-all",
        "--relocatable",
        "--shared",
        "--cooperative-threading",
        "--save-temps",
    ] {
        let flag = format!("{flag}=ignored");
        let error = parse(&["-o", "test.wasm", "input.o", &flag], false)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("unknown argument"), "{flag}: {error}");
    }
    for flag in [
        "--build-id=none",
        "--import-memory=env,mem",
        "--export-memory=mem",
        "--time-trace=trace.json",
    ] {
        assert!(
            parse(&["-o", "test.wasm", "input.o", "--no-entry", flag], false).is_ok(),
            "{flag}"
        );
    }
}

#[test]
fn partial_links_reject_forced_undefined_roots() {
    for args in [
        vec!["-r", "-u", "entry", "input.o"],
        vec!["-r", "--undefined=entry", "input.o"],
    ] {
        let error = parse(&args, false).err().unwrap().to_string();
        assert!(error.contains("--undefined"), "{error}");
    }
}

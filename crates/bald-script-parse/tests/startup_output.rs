use bald_script_parse::parse_linking_bytes_for;

#[test]
fn startup_support_multiplicity_and_native_names() {
    for lld in [false, true] {
        for script in [
            b"STARTUP(one.o) STARTUP(two.o)".as_slice(),
            b"STARTUP(one.o) STARTUP(one.o)",
        ] {
            assert!(parse_linking_bytes_for(script, None, false, lld).is_err());
        }
    }
    assert!(parse_linking_bytes_for(b"STARTUP(one.o)", None, false, true).is_err());
    let script = parse_linking_bytes_for(b"STARTUP(\"raw-\xff.o\")", None, false, false).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            script.startup.unwrap().as_os_str().as_bytes(),
            b"raw-\xff.o"
        );
    }
    #[cfg(not(unix))]
    let _ = script;
}

#[test]
fn first_output_records_its_position_across_input_and_include() {
    let load = |_path: &std::path::Path| Ok(b"INPUT(one.o) OUTPUT(first)".to_vec());
    let script = parse_linking_bytes_for(
        b"INPUT(zero.o) INCLUDE inner.ld OUTPUT(second)",
        Some(&load),
        false,
        true,
    )
    .unwrap();
    assert_eq!(script.output.unwrap().to_str(), Some("first"));
    assert_eq!(script.output_after_inputs, 2);
    let script = parse_linking_bytes_for(b"OUTPUT(first) INPUT(one.o)", None, false, true).unwrap();
    assert_eq!(script.output_after_inputs, 0);
}

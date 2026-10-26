use bald_input_script::parse_for;

#[test]
fn comment_padding_does_not_change_script_identity_at_size_boundary() {
    for lld in [false, true] {
        for size in [(1 << 20) - 1, 1 << 20, (1 << 20) + 1, 2 << 20] {
            let mut text = b"INPUT(entry.o) /*".to_vec();
            text.resize(size - 2, b'x');
            text.extend_from_slice(b"*/");
            let script = parse_for(&text, None, lld)
                .unwrap()
                .expect("a valid script regardless of file size");
            assert_eq!(script.inputs.len(), 1);
            assert_eq!(script.inputs[0].path, std::path::Path::new("entry.o"));
        }
    }
}

#[test]
fn generated_command_lists_above_a_megabyte_preserve_every_input() {
    let count = 32_000;
    let text: String = (0..count)
        .map(|i| format!("INPUT(generated/object_{i:08}_long_name.o)\n"))
        .collect();
    assert!(text.len() > 1 << 20);
    for lld in [false, true] {
        let script = parse_for(text.as_bytes(), None, lld).unwrap().unwrap();
        assert_eq!(script.inputs.len(), count);
        for (i, input) in script.inputs.iter().enumerate() {
            assert_eq!(
                input.path,
                std::path::PathBuf::from(format!("generated/object_{i:08}_long_name.o"))
            );
            assert!(!input.as_needed && !input.binary && input.group == 0);
        }
    }
}

#[test]
fn large_binary_inputs_still_fail_classification() {
    for lld in [false, true] {
        for prefix in [b"\x7fELF".as_slice(), b"INPUT(entry.o) "] {
            let mut binary = prefix.to_vec();
            binary.resize((1 << 20) + 1, b'x');
            if prefix != b"\x7fELF" {
                binary.push(0);
            }
            assert!(parse_for(&binary, None, lld).unwrap().is_none());
        }
    }
}

#[test]
fn large_malformed_scripts_keep_bounded_diagnostics() {
    for lld in [false, true] {
        for suffix in [b"INPUT(".as_slice(), b"GROUP a.o"] {
            let mut text = b"/*".to_vec();
            text.resize((1 << 20) + 1, b'x');
            text.extend_from_slice(b"*/ ");
            text.extend_from_slice(suffix);
            let error = parse_for(&text, None, lld).unwrap_err().to_string();
            assert!(error.contains("expected"), "{error}");
            assert!(error.len() < 512, "diagnostic should remain bounded");
        }
        let error = parse_for(&vec![b'x'; (1 << 20) + 1], None, lld)
            .unwrap_err()
            .to_string();
        assert!(
            error.len() < 512,
            "unknown command diagnostic should remain bounded"
        );
    }
}

#[cfg(unix)]
#[test]
fn output_bytes_survive_implicit_directive_extraction() {
    use std::os::unix::ffi::OsStrExt;

    for lld in [false, true] {
        for name in [
            b"out_\xff".as_slice(),
            b"out_\xc3",
            "out_\u{fffd}".as_bytes(),
        ] {
            let mut text = b"OUTPUT(\"".to_vec();
            text.extend_from_slice(name);
            text.extend_from_slice(b"\")");
            let mut script = parse_for(&text, None, lld).unwrap().unwrap();
            assert_eq!(script.output.as_ref().unwrap().as_os_str().as_bytes(), name);
            let directives = bald_input_script::directives("script.ld", &mut script).unwrap();
            assert_eq!(directives.output.unwrap().as_os_str().as_bytes(), name);
            assert!(script.output.is_none());
        }
    }
}

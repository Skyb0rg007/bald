use bald_pe_extract_types::coff_local_export_target;

fn reference(value: &[u8]) -> Option<&[u8]> {
    let end = value.iter().position(|&b| b == b',').unwrap_or(value.len());
    let spec = &value[..end];
    match spec.iter().position(|&b| b == b'=') {
        Some(equal) => {
            let target = &spec[equal + 1..];
            (!target.is_empty() && !target.contains(&b'.')).then_some(target)
        }
        None => (!spec.is_empty()).then_some(spec),
    }
}

#[test]
fn roots_match_original_delimiter_rules_for_arbitrary_bytes() {
    const ALPHABET: [u8; 6] = [b'a', b',', b'=', b'.', 0, 0xff];
    for length in 0..=7 {
        let mut input = vec![0; length];
        for mut bits in 0..ALPHABET.len().pow(length as u32) {
            for byte in &mut input {
                *byte = ALPHABET[bits % ALPHABET.len()];
                bits /= ALPHABET.len();
            }
            assert_eq!(
                coff_local_export_target(&input),
                reference(&input),
                "{input:?}"
            );
        }
    }
    for length in [15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 1023] {
        let name = "n".repeat(length);
        for suffix in [
            "",
            ",DATA",
            "=local",
            "=module.target",
            "==other",
            "=,DATA",
            ",=other",
        ] {
            let input = format!("{name}{suffix}");
            assert_eq!(
                coff_local_export_target(input.as_bytes()),
                reference(input.as_bytes())
            );
        }
    }
}

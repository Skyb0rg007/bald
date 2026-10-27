use bald_llvm_glob::{class_len, has_wildcards, normalize};

// Scalar reference retained from the original validated implementation.
fn reference(pattern: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    if !has_wildcards(pattern) {
        return Ok(None);
    }
    let mut output: Option<Vec<u8>> = None;
    let mut at = 0;
    while at < pattern.len() {
        match pattern[at] {
            b'\\' => {
                if at + 1 == pattern.len() {
                    return Err("invalid glob pattern: trailing backslash");
                }
                if let Some(output) = &mut output {
                    output.extend_from_slice(&pattern[at..at + 2]);
                }
                at += 2;
            }
            b'[' => {
                let end =
                    class_len(&pattern[at..])?.ok_or("invalid glob pattern: unmatched '['")? + at;
                if matches!(&pattern[at..end], b"[!]" | b"[^]") {
                    output
                        .get_or_insert_with(|| pattern[..at].to_vec())
                        .push(b'?');
                    at = end;
                    continue;
                }
                for index in at..end {
                    if index > at && matches!(pattern[index], b'[' | b'\\') {
                        output
                            .get_or_insert_with(|| pattern[..index].to_vec())
                            .push(b'\\');
                    }
                    if let Some(output) = &mut output {
                        output.push(pattern[index]);
                    }
                }
                at = end;
            }
            byte => {
                if let Some(output) = &mut output {
                    output.push(byte);
                }
                at += 1;
            }
        }
    }
    Ok(output)
}

#[test]
fn vector_scan_preserves_scalar_reference_on_exhaustive_short_inputs() {
    let alphabet = b"a[]\\-!^*";
    for length in 0..=6u32 {
        for mut value in 0..alphabet.len().pow(length) {
            let mut bytes = vec![0; length as usize];
            for byte in &mut bytes {
                *byte = alphabet[value % alphabet.len()];
                value /= alphabet.len();
            }
            assert_eq!(normalize(&bytes), reference(&bytes), "{bytes:?}");
        }
    }
}

#[test]
fn byte_identity_and_multiple_classes_survive_longer_inputs() {
    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..10_000 {
        let mut bytes = [0u8; 64];
        for byte in &mut bytes {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *byte = (state >> 32) as u8;
        }
        assert_eq!(normalize(&bytes), reference(&bytes), "{bytes:?}");
    }
}

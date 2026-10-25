use bald_ar::{gnu_member_name, long_name_end};

mod reference;

#[test]
fn terminators_match_original_exhaustively() {
    const ALPHABET: [u8; 5] = [0, b'/', b'\n', b'a', 255];
    for length in 0..=8 {
        let mut bytes = vec![0; length];
        for mut pattern in 0..5usize.pow(length as u32) {
            for byte in &mut bytes {
                *byte = ALPHABET[pattern % ALPHABET.len()];
                pattern /= ALPHABET.len();
            }
            for fallback in [0, b'/', b'\n', b'a', 255, b'\r'] {
                assert_eq!(
                    long_name_end(&bytes, fallback),
                    reference::long_name_end(&bytes, fallback),
                    "{bytes:?}, fallback {fallback}"
                );
            }
        }
    }
}

#[test]
fn arbitrary_bytes_and_fallbacks_match_original_across_slice_boundaries() {
    let mut state = 0x123456789abcdef0u64;
    let bytes: Vec<_> = (0..8192)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    for start in 0..64 {
        for len in [
            0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 63, 64, 65, 255, 256, 1024, 4096,
        ] {
            let entry = &bytes[start..start + len];
            for fallback in 0..=255 {
                assert_eq!(
                    long_name_end(entry, fallback),
                    reference::long_name_end(entry, fallback),
                    "start {start}, length {len}, fallback {fallback}"
                );
            }
        }
    }
}

#[test]
fn names_keep_dialect_precedence_and_do_not_cross_a_nul() {
    for (entry, expected) in [
        (b"".as_slice(), None),
        (b"\0later/\n", Some(0)),
        (b"/\nnext\0", Some(0)),
        (b"dir/new\nline.o/\nlater\0", Some(14)),
        (b"first\0second/\n", Some(5)),
        (b"first/\nsecond\0", Some(5)),
        (b"dir/name.o/", None),
        (b"\n/", None),
    ] {
        assert_eq!(long_name_end(entry, 0), expected);
    }
    // GNU's fallback newline does not take precedence over a later /newline,
    // even if an embedded NUL precedes it. This is the original byte policy.
    assert_eq!(long_name_end(b"a\n\0b/\n", b'\n'), Some(4));
    assert_eq!(
        gnu_member_name(b"/0             ", b"dir/new\nline.o/\n"),
        Some(b"dir/new\nline.o".as_slice())
    );
}

#[test]
fn long_prefixes_and_terminators_at_vector_boundaries_match_reference() {
    for alignment in 0..64 {
        for end in [
            0, 1, 7, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 1023, 4095,
        ] {
            for suffix in [
                b"/\n".as_slice(),
                b"\0",
                b"\n",
                b"/",
                b"\0later/\n",
                b"\nlater/\n",
            ] {
                let mut storage = vec![b'x'; alignment + end];
                storage.extend_from_slice(suffix);
                let entry = &storage[alignment..];
                for fallback in [0, b'\n', b'/', b'x', b'\r'] {
                    assert_eq!(
                        long_name_end(entry, fallback),
                        reference::long_name_end(entry, fallback),
                        "alignment={alignment}, end={end}, suffix={suffix:?}, fallback={fallback}"
                    );
                }
            }
        }
    }
}

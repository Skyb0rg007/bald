use bald_ar::{gnu_member_name, long_name_end};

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
    assert_eq!(gnu_member_name(b"/0             ", b"dir/new\nline.o/\n"), Some(b"dir/new\nline.o".as_slice()));
}

#[test]
fn long_prefixes_and_terminators_at_vector_boundaries() {
    for alignment in 0..64 {
        for end in [0, 1, 7, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 1023, 4095] {
            // Expected results for the fallbacks NUL, newline and slash.
            let later = Some(end + 6);
            for (suffix, expected) in [
                (b"/\n".as_slice(), [Some(end); 3]),
                (b"\0", [Some(end), None, None]),
                (b"\n", [None, Some(end), None]),
                (b"/", [None, None, Some(end)]),
                (b"\0later/\n", [Some(end), later, later]),
                (b"\nlater/\n", [later; 3]),
            ] {
                let mut storage = vec![b'x'; alignment + end];
                storage.extend_from_slice(suffix);
                let entry = &storage[alignment..];
                for (fallback, expected) in [0, b'\n', b'/'].into_iter().zip(expected) {
                    assert_eq!(
                        long_name_end(entry, fallback),
                        expected,
                        "alignment={alignment}, end={end}, suffix={suffix:?}, fallback={fallback}"
                    );
                }
            }
        }
    }
}

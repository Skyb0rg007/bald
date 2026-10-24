use bald_coff_directives::{Directive, append};
use std::borrow::Cow;

mod reference;

fn check(input: &[u8]) {
    let prefix = || {
        (
            Cow::Borrowed(b"KEEP".as_slice()),
            Some(Cow::Borrowed(b"old".as_slice())),
        )
    };
    let mut actual: Vec<Directive<'_>> = vec![prefix()];
    let mut expected = vec![prefix()];
    append(input, &mut actual);
    reference::append(input, &mut expected);
    assert_eq!(actual, expected, "input {input:?}");
    for (actual, expected) in actual.iter().zip(&expected) {
        for (a, b) in
            std::iter::once((&actual.0, &expected.0)).chain(actual.1.iter().zip(&expected.1))
        {
            assert_eq!(matches!(a, Cow::Borrowed(_)), matches!(b, Cow::Borrowed(_)));
            if let (Cow::Borrowed(a), Cow::Borrowed(b)) = (a, b)
                && !a.is_empty()
            {
                assert_eq!(a.as_ptr(), b.as_ptr());
            }
        }
    }
}

#[test]
fn short_quote_escape_and_separator_sequences_match_original() {
    const ALPHABET: [u8; 8] = [0, b' ', b'"', b'\\', b'/', b'-', b':', b'x'];
    let mut cases = 0;
    for length in 0..=7 {
        let mut bytes = vec![0; length];
        for mut pattern in 0..8usize.pow(length as u32) {
            for byte in &mut bytes {
                *byte = ALPHABET[pattern % 8];
                pattern /= 8;
            }
            check(&bytes);
            cases += 1;
        }
    }
    println!("short exhaustive inputs: {cases}");
}

#[test]
fn every_byte_and_byte_pair_matches_original() {
    for first in 0..=255 {
        check(&[first]);
        for second in 0..=255 {
            check(&[first, second]);
        }
    }
}

#[test]
fn long_spans_quote_boundaries_and_backslash_runs_match_original() {
    for padding in 0..32 {
        for length in [0, 1, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 4096] {
            for slashes in 0..13 {
                for ending in [b"\" /NEXT:ok".as_slice(), b"\"\"tail\" /NEXT:ok", b""] {
                    let mut bytes = vec![0xa5; padding];
                    bytes.extend_from_slice(b"/EXPORT:\"");
                    bytes.extend(std::iter::repeat_n(b'x', length));
                    bytes.extend_from_slice(b" \0\n");
                    bytes.extend(std::iter::repeat_n(b'\\', slashes));
                    bytes.extend_from_slice(ending);
                    check(&bytes[padding..]);
                }
            }
        }
    }
}

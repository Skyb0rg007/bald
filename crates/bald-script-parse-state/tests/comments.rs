mod reference;
use bald_error::{Diagnostic, ErrorKind};
use bald_script_parse_state::{Parser, State};
fn check(bytes: &[u8], pos: usize, prior: bool) {
    let state = || State {
        lex_error: prior.then(|| Diagnostic::at(ErrorKind::MalformedInput, 17, "prior error")),
        ..Default::default()
    };
    let mut a = state();
    let mut b = state();
    let make = |st| Parser {
        src: bytes,
        pos,
        st,
        load: None,
        include_eof: false,
        output_address: false,
    };
    let mut pa = make(&mut a);
    let mut pb = make(&mut b);
    pa.skip_ws();
    reference::Original(&mut pb).skip_ws();
    assert_eq!(pa.pos, pb.pos, "input length {}, start {pos}", bytes.len());
    pa.skip_ws();
    reference::Original(&mut pb).skip_ws();
    assert_eq!(pa.pos, pb.pos);
    assert_eq!(
        format!("{:?}", pa.st.lex_error),
        format!("{:?}", pb.st.lex_error)
    );
}
#[test]
fn all_prefix_boundaries_alignments_and_truncations_match() {
    for length in (0..=520).chain([1024, 4096, 65536]) {
        for padding in [0, 1, 7, 15, 31, 63] {
            for pattern in [b"x".as_slice(), b"*", b"/", b"*x/x"] {
                let mut bytes = vec![b' '; padding];
                bytes.extend_from_slice(b"/*");
                bytes.extend((0..length).map(|i| pattern[i % pattern.len()]));
                for closed in [false, true] {
                    let mut input = bytes.clone();
                    if closed {
                        input.extend_from_slice(b"*/# line\r\n /* more */ token");
                    }
                    check(&input, 0, false);
                    check(&input, padding, false);
                }
            }
        }
    }
}
#[test]
fn generated_bytes_preserve_stopping_offsets_and_first_diagnostic() {
    let mut seed = 19111u64;
    for case in 0..4096 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut bytes = Vec::new();
        if case % 2 == 0 {
            bytes.extend_from_slice(b" \t/*");
        }
        for _ in 0..(seed as usize % 1024) {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            bytes.push(b" \t\n\r\x0b/*#x\0\xff"[(seed >> 32) as usize % 11]);
        }
        for start in [0, bytes.len() / 2, bytes.len()] {
            check(&bytes, start, false);
            check(&bytes, start, true);
        }
    }
}
#[test]
fn overlapping_markers_and_line_endings_match() {
    for input in [
        b"".as_slice(),
        b"/",
        b"/*/",
        b"/**/",
        b"/***/",
        b"/*/*/",
        b"//",
        b"#",
        b"#\r",
        b"#\r\n",
        b"#/*not a block*/\n token",
        b"/* outer /* inner */ token",
        b"/*a*/#line\n/*unclosed",
        b" \x0b\t\n\r\x0c token",
    ] {
        for start in 0..=input.len() {
            check(input, start, false);
            check(input, start, true);
        }
    }
}

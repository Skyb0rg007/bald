use bald_error::Diagnostic;
use bald_error_core::ErrorKind;
use bald_script_parse_state::{Parser, State};

/// Skip from `pos`, twice, returning the stopping offset and the lexer
/// error (as text) left behind.
fn skip(bytes: &[u8], pos: usize, prior: bool) -> (usize, Option<String>) {
    let mut st = State {
        lex_error: prior.then(|| Diagnostic::at(ErrorKind::MalformedInput, 17, "prior error")),
        ..Default::default()
    };
    let mut parser = Parser { src: bytes, pos, st: &mut st, load: None, include_eof: false, output_address: false };
    parser.skip_ws();
    let first = parser.pos;
    parser.skip_ws();
    assert_eq!(parser.pos, first, "skipping is idempotent");
    (first, st.lex_error.map(|error| format!("{error:?}")))
}

fn unclosed(at: usize) -> Option<String> {
    let message = "unclosed comment (unterminated comment in linker script)";
    Some(format!("{:?}", Diagnostic::at(ErrorKind::MalformedInput, at, message)))
}

#[test]
fn comment_bodies_of_every_length_end_at_their_first_terminator() {
    for length in (0..=520).chain([1024, 4096, 65536]) {
        for padding in [0, 1, 7, 15, 31, 63] {
            // None of these bodies contains `*/`, even next to the opener
            // or the terminator.
            for pattern in [b"x".as_slice(), b"*", b"/", b"*x/x"] {
                let mut bytes = vec![b' '; padding];
                bytes.extend_from_slice(b"/*");
                bytes.extend((0..length).map(|i| pattern[i % pattern.len()]));
                for start in [0, padding] {
                    assert_eq!(skip(&bytes, start, false), (bytes.len(), unclosed(padding)), "length {length}");
                    let mut closed = bytes.clone();
                    closed.extend_from_slice(b"*/# line\r\n /* more */ token");
                    assert_eq!(skip(&closed, start, false), (closed.len() - 5, None), "length {length}");
                }
            }
        }
    }
}

#[test]
fn overlapping_markers_and_line_endings() {
    for (input, end, error) in [
        (b"".as_slice(), 0, None),
        (b"/", 0, None),
        (b"/*/", 3, Some(0)),
        (b"/**/", 4, None),
        (b"/***/", 5, None),
        (b"/*/*/", 5, None),
        (b"//", 0, None),
        (b"#", 1, None),
        (b"#\r", 2, None),
        (b"#\r\n", 3, None),
        (b"#/*not a block*/\n token", 18, None),
        (b"/* outer /* inner */ token", 21, None),
        (b"/*a*/#line\n/*unclosed", 21, Some(11)),
        (b" \x0b\t\n\r\x0c token", 7, None),
    ] {
        assert_eq!(skip(input, 0, false), (end, error.and_then(unclosed)), "{input:?}");
        // An earlier lexer error is kept rather than replaced.
        let prior = format!("{:?}", Diagnostic::at(ErrorKind::MalformedInput, 17, "prior error"));
        assert_eq!(skip(input, 0, true), (end, Some(prior)), "{input:?}");
        assert_eq!(skip(input, input.len(), false), (input.len(), None));
    }
}

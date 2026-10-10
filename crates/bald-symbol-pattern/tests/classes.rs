use bald_symbol_pattern::Pattern;
#[test]
fn posix_alnum_class() {
    let pattern = Pattern::parse("[[:alnum:]]");
    for &byte in b"\x41\x37" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x5f"));
    assert!(Pattern::parse("[![:alnum:]]").matches(b"\x5f"));
    assert!(Pattern::parse("x*[[:alnum:]]z").matches(&[b'x', yes_byte_alnum(), b'z']));
}
fn yes_byte_alnum() -> u8 {
    55
}
#[test]
fn posix_alpha_class() {
    let pattern = Pattern::parse("[[:alpha:]]");
    for &byte in b"\x41\x7a" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x37"));
    assert!(Pattern::parse("[![:alpha:]]").matches(b"\x37"));
    assert!(Pattern::parse("x*[[:alpha:]]z").matches(&[b'x', yes_byte_alpha(), b'z']));
}
fn yes_byte_alpha() -> u8 {
    122
}
#[test]
fn posix_blank_class() {
    let pattern = Pattern::parse("[[:blank:]]");
    for &byte in b"\x20\x09" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x0a"));
    assert!(Pattern::parse("[![:blank:]]").matches(b"\x0a"));
    assert!(Pattern::parse("x*[[:blank:]]z").matches(&[b'x', yes_byte_blank(), b'z']));
}
fn yes_byte_blank() -> u8 {
    9
}
#[test]
fn posix_cntrl_class() {
    let pattern = Pattern::parse("[[:cntrl:]]");
    for &byte in b"\x00\x09" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x41"));
    assert!(Pattern::parse("[![:cntrl:]]").matches(b"\x41"));
    assert!(Pattern::parse("x*[[:cntrl:]]z").matches(&[b'x', yes_byte_cntrl(), b'z']));
}
fn yes_byte_cntrl() -> u8 {
    9
}
#[test]
fn posix_digit_class() {
    let pattern = Pattern::parse("[[:digit:]]");
    for &byte in b"\x30\x37" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x41"));
    assert!(Pattern::parse("[![:digit:]]").matches(b"\x41"));
    assert!(Pattern::parse("x*[[:digit:]]z").matches(&[b'x', yes_byte_digit(), b'z']));
}
fn yes_byte_digit() -> u8 {
    55
}
#[test]
fn posix_graph_class() {
    let pattern = Pattern::parse("[[:graph:]]");
    for &byte in b"\x41\x21" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x20"));
    assert!(Pattern::parse("[![:graph:]]").matches(b"\x20"));
    assert!(Pattern::parse("x*[[:graph:]]z").matches(&[b'x', yes_byte_graph(), b'z']));
}
fn yes_byte_graph() -> u8 {
    33
}
#[test]
fn posix_lower_class() {
    let pattern = Pattern::parse("[[:lower:]]");
    for &byte in b"\x61\x7a" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x41"));
    assert!(Pattern::parse("[![:lower:]]").matches(b"\x41"));
    assert!(Pattern::parse("x*[[:lower:]]z").matches(&[b'x', yes_byte_lower(), b'z']));
}
fn yes_byte_lower() -> u8 {
    122
}
#[test]
fn posix_print_class() {
    let pattern = Pattern::parse("[[:print:]]");
    for &byte in b"\x20\x41" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x0a"));
    assert!(Pattern::parse("[![:print:]]").matches(b"\x0a"));
    assert!(Pattern::parse("x*[[:print:]]z").matches(&[b'x', yes_byte_print(), b'z']));
}
fn yes_byte_print() -> u8 {
    65
}
#[test]
fn posix_punct_class() {
    let pattern = Pattern::parse("[[:punct:]]");
    for &byte in b"\x5f\x21" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x41"));
    assert!(Pattern::parse("[![:punct:]]").matches(b"\x41"));
    assert!(Pattern::parse("x*[[:punct:]]z").matches(&[b'x', yes_byte_punct(), b'z']));
}
fn yes_byte_punct() -> u8 {
    33
}
#[test]
fn posix_space_class() {
    let pattern = Pattern::parse("[[:space:]]");
    for &byte in b"\x20\x0a\x09" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x41"));
    assert!(Pattern::parse("[![:space:]]").matches(b"\x41"));
    assert!(Pattern::parse("x*[[:space:]]z").matches(&[b'x', yes_byte_space(), b'z']));
}
fn yes_byte_space() -> u8 {
    9
}
#[test]
fn posix_upper_class() {
    let pattern = Pattern::parse("[[:upper:]]");
    for &byte in b"\x41\x5a" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x61"));
    assert!(Pattern::parse("[![:upper:]]").matches(b"\x61"));
    assert!(Pattern::parse("x*[[:upper:]]z").matches(&[b'x', yes_byte_upper(), b'z']));
}
fn yes_byte_upper() -> u8 {
    90
}
#[test]
fn posix_xdigit_class() {
    let pattern = Pattern::parse("[[:xdigit:]]");
    for &byte in b"\x30\x41\x66" {
        assert!(pattern.matches(&[byte]));
    }
    assert!(!pattern.matches(b"\x47"));
    assert!(Pattern::parse("[![:xdigit:]]").matches(b"\x47"));
    assert!(Pattern::parse("x*[[:xdigit:]]z").matches(&[b'x', yes_byte_xdigit(), b'z']));
}
fn yes_byte_xdigit() -> u8 {
    102
}

#[test]
fn escaped_metacharacters_are_literal() {
    for (pattern, name) in [
        (r"foo\*", "foo*"),
        (r"foo\?", "foo?"),
        (r"foo\[", "foo["),
        (r"foo\\bar", r"foo\bar"),
    ] {
        assert!(Pattern::parse(pattern).matches(name.as_bytes()));
        assert!(!Pattern::parse(pattern).matches(b"foobar"));
    }
}
#[test]
fn escaped_star_followed_by_a_real_star() {
    assert!(Pattern::parse(r"foo\**").matches(b"foo*tail"));
    assert!(!Pattern::parse(r"foo\**").matches(b"footail"));
}
#[test]
fn escape_inside_class() {
    assert!(Pattern::parse(r"[\]]").matches(b"]"));
    assert!(Pattern::parse(r"[a\-c]").matches(b"-"));
    assert!(!Pattern::parse(r"[a\-c]").matches(b"b"));
}
#[test]
fn unmatched_class_opener_is_literal() {
    assert!(Pattern::parse("foo[bar").matches(b"foo[bar"));
    assert!(Pattern::parse("*foo[bar").matches(b"fooXfoo[bar"));
    assert!(!Pattern::parse("foo[bar").matches(b"foobar"));
}

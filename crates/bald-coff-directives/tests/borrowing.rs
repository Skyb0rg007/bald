use bald_coff_directives::{Directive, append};
use std::borrow::Cow;

fn parse(input: &[u8]) -> Vec<Directive<'_>> {
    let mut out = vec![(Cow::Borrowed(b"KEEP".as_slice()), Some(Cow::Borrowed(b"old".as_slice())))];
    append(input, &mut out);
    out
}

#[test]
fn unquoted_tokens_borrow_the_section_and_follow_existing_directives() {
    let input = b"  /defaultlib:libcmt\t-include:x\n/merge:a=b:c /bare";
    let parsed = parse(input);
    let expected: &[(&[u8], Option<&[u8]>)] = &[
        (b"KEEP", Some(b"old")),
        (b"defaultlib", Some(b"libcmt")),
        (b"include", Some(b"x")),
        (b"merge", Some(b"a=b:c")),
        (b"bare", None),
    ];
    assert_eq!(parsed.len(), expected.len());
    for ((name, value), (want_name, want_value)) in parsed.iter().zip(expected).skip(1) {
        assert_eq!((name.as_ref(), value.as_deref()), (*want_name, *want_value));
        assert!(matches!(name, Cow::Borrowed(_)) && matches!(value, None | Some(Cow::Borrowed(_))));
        let at = name.as_ptr() as usize - input.as_ptr() as usize;
        assert_eq!(&input[at..at + name.len()], name.as_ref());
    }
}

#[test]
fn quoting_is_undone_into_owned_text() {
    let parsed = parse(b"/export:\"a b\" /x:\"\" /y:\\\\\\\"z \"/q\"uote");
    let values: Vec<_> = parsed[1..].iter().map(|(name, value)| (name.as_ref(), value.as_deref())).collect();
    assert_eq!(
        values,
        [
            (b"export".as_slice(), Some(b"a b".as_slice())),
            (b"x", Some(b"".as_slice())),
            (b"y", Some(b"\\\"z".as_slice())),
            (b"quote", None),
        ]
    );
    // A quoted token is rebuilt whole, its name included.
    assert!(matches!(parsed[1], (Cow::Owned(_), Some(Cow::Owned(_)))));
}

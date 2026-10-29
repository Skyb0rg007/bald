use bald_input_script::{directives, parse};

#[test]
fn input_script_preserves_as_needed_scope() {
    let script = parse(
        b"OUTPUT_FORMAT(\"elf64-x86-64\") GROUP(\"a path.o\" AS_NEEDED(libx.so liby.so) elf-helper.o)",
        None,
    )
    .unwrap()
    .unwrap();
    let got: Vec<_> = script
        .inputs
        .iter()
        .map(|entry| (entry.path.to_str().unwrap(), entry.as_needed))
        .collect();
    assert_eq!(
        got,
        [
            ("a path.o", false),
            ("libx.so", true),
            ("liby.so", true),
            ("elf-helper.o", false),
        ]
    );
}

#[test]
fn input_script_preserves_syntax_errors() {
    for malformed in [&b"GROUP(a.o AS_NEEDED(libx.so)"[..], &b"GROUP a.o"[..]] {
        let error = parse(malformed, None).unwrap_err().to_string();
        assert!(
            error.contains("expected"),
            "parser diagnostic was lost: {error}"
        );
    }
}

#[test]
fn directives_without_files_make_a_script() {
    let mut script = parse(b"ENTRY(go) EXTERN(a b) PROVIDE(p = 1); q = a + 1;", None)
        .unwrap()
        .unwrap();
    let found = directives("s.ld", &mut script).unwrap();
    assert_eq!(found.entry.as_deref(), Some(b"go".as_slice()));
    assert_eq!(found.externs, ["a", "b"]);
    let names: Vec<_> = (found.assignments.iter())
        .map(|a| (a.name.as_bytes(), a.provide))
        .collect();
    assert_eq!(names, [(b"p".as_slice(), true), (b"q".as_slice(), false)]);
    assert!(parse(b"OUTPUT_ARCH(i386:x86-64)", None).unwrap().is_some());
    let mut layout = parse(b"SECTIONS { .text : { *(.text) } }", None)
        .unwrap()
        .unwrap();
    let found = directives("l.ld", &mut layout).unwrap();
    assert!(found.sections.is_some() && found.assignments.is_empty());
}

#[test]
fn scripts_asking_nothing_are_still_scripts() {
    for text in [
        &b""[..],
        b"/* nothing */\n",
        b"  \n",
        b"TARGET(elf64-x86-64)",
    ] {
        let script = parse(text, None).unwrap().expect("a linker script");
        assert!(script.inputs.is_empty() && script.sections.is_none());
    }
    let garbage = [
        &b"\x00\x00\x00\x00"[..],
        b"\x7fELF\x02\x01\xff\xfe",
        b"a\x00b",
    ];
    for data in garbage {
        assert!(parse(data, None).unwrap().is_none());
    }
}

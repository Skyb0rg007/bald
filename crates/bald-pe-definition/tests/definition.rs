//! Module-definition parsing as lld-link 23 and GNU ld read it.
mod common;

use bald_pe_definition::parse_module_definition;

#[test]
fn parses_names_exports_aliases_and_attributes() {
    let parsed = parse_module_definition(
        "api.def",
        b"; comment\nLIBRARY \"api name.dll\" BASE=0x1a0000000\n\
          STACKSIZE 0x300000,0x8000\n\
          HEAPSIZE 4194304,36864\n\
          VERSION 7.5\n\
          EXPORTS first=internal @7 NONAME PRIVATE\n\
          forwarded = KERNEL32.GetCurrentProcessId\n\
          value DATA\n",
        false,
    )
    .unwrap();
    assert_eq!(
        parsed.name.as_ref().map(|s| s.to_string()).as_deref(),
        Some("api name.dll")
    );
    assert_eq!(parsed.image_base, Some(0x1a0000000));
    assert_eq!(parsed.stack, Some((0x300000, Some(0x8000))));
    assert_eq!(parsed.heap, Some((4_194_304, Some(36_864))));
    assert_eq!(parsed.image_version, Some((7, 5)));
    assert_eq!(
        common::specs(&parsed.exports),
        [
            "first=internal,@7,NONAME,PRIVATE",
            "forwarded=KERNEL32.GetCurrentProcessId",
            "value,DATA",
        ]
    );
}

/// The import name lld-link and GNU ld give `LIBRARY mylib` and the like.
#[test]
fn image_names_take_each_linkers_default_extension() {
    let name = |text: &str, gnu, dll| {
        parse_module_definition("api.def", text.as_bytes(), false)
            .unwrap()
            .image_name(gnu, dll)
    };
    assert_eq!(name("LIBRARY mylib\n", false, true).unwrap(), "mylib.dll");
    assert_eq!(name("NAME prog\n", false, false).unwrap(), "prog.exe");
    assert_eq!(name("LIBRARY a.b\n", false, true).unwrap(), "a.b");
    assert_eq!(name("LIBRARY \"d/x\"\n", false, true).unwrap(), "x.dll");
    assert_eq!(name("LIBRARY d/x.y/z\n", false, true).unwrap(), "z.dll");
    assert_eq!(name("NAME d/x.y/z\n", false, false).unwrap(), "z.exe");
    assert_eq!(name("LIBRARY d/x\n", true, false).unwrap(), "x.dll");
    assert_eq!(name("NAME d\\x\n", true, true).unwrap(), "x.exe");
    assert_eq!(name("EXPORTS f\n", true, true), None);
    let output = |text: &str| {
        parse_module_definition("api.def", text.as_bytes(), false)
            .unwrap()
            .output_name()
    };
    assert_eq!(output("LIBRARY mylib\n").unwrap(), "mylib.dll");
    assert_eq!(output("NAME prog\n").unwrap(), "prog.exe");
    assert_eq!(output("LIBRARY \"d/x\"\n").unwrap(), "d/x.dll");
    assert_eq!(output("LIBRARY my.lib2\n").unwrap(), "my.lib2");
    assert_eq!(output("EXPORTS f\n"), None);
}

#[test]
fn accepts_an_export_on_the_exports_line_and_rejects_ignored_state() {
    let parsed =
        parse_module_definition("api.def", "\u{feff}EXPORTS answer @1\n".as_bytes(), false)
            .unwrap();
    assert_eq!(common::specs(&parsed.exports), ["answer,@1"]);
    // As lld-link reads it, an ordinal may stand apart from its `@`.
    let parsed =
        parse_module_definition("api.def", b"EXPORTS\nanswer @ 2 NONAME\n", false).unwrap();
    assert_eq!(common::specs(&parsed.exports), ["answer,@2,NONAME"]);
    assert_eq!(
        parse_module_definition("api.def", b"STACKSIZE 4096\n", false)
            .unwrap()
            .stack,
        Some((4096, None))
    );
    assert!(parse_module_definition("api.def", b"STACKSIZE 4096,\n", false).is_err());
    assert!(parse_module_definition("api.def", b"LIBRARY api BASE=oops\n", false).is_err());
}

#[test]
fn rejects_malformed_export_syntax() {
    for (definition, gnu) in [
        ("EXPORTS\nfoo @0\n", true),
        ("EXPORTS\nfoo @1 @2\n", true),
        ("EXPORTS\nfoo @70000\n", true),
        ("EXPORTS\nfoo NONAME\n", false),
        ("EXPORTS\nfoo, bar\n", false),
        ("EXPORTS\nfoo @3, NONAME\n", false),
        ("EXPORTS\nfoo , @3\n", true),
        ("EXPORTS\nfoo DATA @3\n", true),
        ("EXPORTS\nfoo PRIVATE NONAME\n", false),
        ("EXPORTS\nfoo=.target\n", false),
        ("EXPORTS\nfoo=target.\n", false),
    ] {
        assert!(
            parse_module_definition("api.def", definition.as_bytes(), gnu).is_err(),
            "accepted {definition:?}"
        );
    }
}

/// lld-link 23's ordinals: `@` takes the next token whatever it is, a
/// number it cannot read or 0 is no ordinal, the last one counts, and
/// an `@` word that is no number is the next export.
#[test]
fn ordinals_read_as_lld_link_reads_them() {
    for (definition, exports) in [
        ("EXPORTS\nf1 @ \"3\"\n", &["f1,@3"][..]),
        ("EXPORTS\nf1 @\n3\n", &["f1,@3"]),
        ("EXPORTS\nf1 @", &["f1"]),
        ("EXPORTS\nf1 @ NONAME\n", &["f1"]),
        ("EXPORTS\nf1 @ 70000\n", &["f1"]),
        ("EXPORTS\nf1 @0\n", &["f1"]),
        ("EXPORTS\nf1 @1 @2\n", &["f1,@2"]),
        ("EXPORTS\nf1 @\nf2\nf3\n", &["f1", "f3"]),
        ("EXPORTS\nf1 @70000\n", &["f1", "@70000"]),
        ("EXPORTS\nf1 PRIVATE DATA @4\n", &["f1,@4,DATA,PRIVATE"]),
        ("EXPORTS\nf1 @3\nNONAME f2\n", &["f1,@3,NONAME", "f2"]),
        ("EXPORTS\n_std@4\n@fst@4\n", &["_std@4", "@fst@4"]),
        ("EXPORTS\nf1 DATA @fst@4 @3\n", &["f1,DATA", "@fst@4,@3"]),
    ] {
        let parsed = parse_module_definition("api.def", definition.as_bytes(), false).unwrap();
        assert_eq!(common::specs(&parsed.exports), exports, "{definition:?}");
    }
}

/// GNU ld's lexer reads `@` alone or before a digit as an ordinal's,
/// and any other `@` word, a fastcall name, as the next export, as
/// ld.bfd and ld.lld both do.
#[test]
fn gnu_fastcall_exports_follow_other_exports() {
    for (definition, exports) in [
        ("EXPORTS\nstd@4\n@fst@4\n", &["std@4", "@fst@4"][..]),
        ("EXPORTS\nfoo @f1\n", &["foo", "@f1"]),
        ("EXPORTS\nf1 @fst@4=@fst@4\n", &["f1", "@fst@4"]),
        ("EXPORTS\nf1 @5 @fst@4 @3\n", &["f1,@5", "@fst@4,@3"]),
        ("EXPORTS\nf1 DATA\n@fst@4\n", &["f1,DATA", "@fst@4"]),
        ("EXPORTS\nf1\n@5\n", &["f1,@5"]),
        ("EXPORTS\nf1\n@ 5 NONAME\n", &["f1,@5,NONAME"]),
        // strtoul's bases, as GNU ld reads ordinals.
        ("EXPORTS\nf1 @0x1F\n", &["f1,@31"]),
        ("EXPORTS\nf1 @ 0x10\n", &["f1,@16"]),
        ("EXPORTS\nf1 @010\n", &["f1,@8"]),
        ("EXPORTS\nf1 @1a\n", &["f1,@1"]),
    ] {
        let parsed = parse_module_definition("api.def", definition.as_bytes(), true).unwrap();
        assert_eq!(common::specs(&parsed.exports), exports, "{definition:?}");
    }
    for definition in [
        "EXPORTS\nf1 @08\n",
        "EXPORTS\nf1 @0x10000\n",
        "EXPORTS\nf1 @0X10\n",
    ] {
        assert!(
            parse_module_definition("api.def", definition.as_bytes(), true).is_err(),
            "accepted {definition:?}"
        );
    }
    let error = parse_module_definition("api.def", b"EXPORTS\nf1 DATA\n@5\n", true);
    assert!(
        error
            .unwrap_err()
            .to_string()
            .contains("after an attribute")
    );
}

/// Sizes and bases read as each reference reads them: with C's or
/// LLVM's base prefixes, a leading `0` octal.
#[test]
fn numbers_take_their_readers_base_prefixes() {
    for (gnu, text, stack) in [
        (false, "STACKSIZE 010,0x10\n", Some((8, Some(16)))),
        (false, "STACKSIZE 0b100,0o7\n", Some((4, Some(7)))),
        (false, "STACKSIZE 0X20\n", Some((32, None))),
        (false, "STACKSIZE 0\n", Some((0, None))),
        (false, "STACKSIZE 09\n", None),
        (false, "STACKSIZE 0x-1\n", None),
        (true, "STACKSIZE 0200000,010\n", Some((65536, Some(8)))),
        (true, "STACKSIZE 0x10\n", Some((16, None))),
    ] {
        let parsed = parse_module_definition("api.def", text.as_bytes(), gnu);
        assert_eq!(
            parsed.ok().map(|d| d.stack.unwrap()),
            stack,
            "{text:?} gnu={gnu}"
        );
    }
    let base = |gnu| {
        parse_module_definition("api.def", b"LIBRARY x BASE=010000000\n", gnu)
            .unwrap()
            .image_base
    };
    assert_eq!([base(false), base(true)], [Some(0x200000); 2]);
    // GNU ld's name is optional before its BASE keyword.
    let parsed = parse_module_definition("api.def", b"LIBRARY BASE=0x10000000\n", true).unwrap();
    assert_eq!((parsed.name, parsed.image_base), (None, Some(0x1000_0000)));
    let parsed =
        parse_module_definition("api.def", b"SECTIONS\n.shared READ, WRITE, SHARED\n", true)
            .unwrap();
    assert_eq!(parsed.directives, ["/section:.shared,RWS"]);
}

#[test]
fn trailing_comments_are_ignored_after_every_directive() {
    let parsed = parse_module_definition("comments.def", b"LIBRARY api ; module\nVERSION 2.3 ; version\nSTACKSIZE 4096,512 ; stack\nEXPORTS answer @1 ; export\nSECTIONS .data READ WRITE ; section\n", false).unwrap();
    assert_eq!(
        parsed.name.as_ref().map(|s| s.to_string()).as_deref(),
        Some("api")
    );
    assert_eq!(parsed.image_version, Some((2, 3)));
    assert_eq!(parsed.stack, Some((4096, Some(512))));
    assert_eq!(common::specs(&parsed.exports), ["answer,@1"]);
    assert_eq!(parsed.directives, ["/section:.data,RW"]);
}

#[test]
fn statement_keywords_are_case_sensitive() {
    let parsed = parse_module_definition(
        "names.def",
        b"LIBRARY api\nEXPORTS\n  data\n  version\n  name\n  Code\n  library\n  exports @7\n",
        false,
    )
    .unwrap();
    assert_eq!(
        parsed.name.as_ref().map(|s| s.to_string()).as_deref(),
        Some("api")
    );
    assert_eq!(
        common::specs(&parsed.exports),
        ["data", "version", "name", "Code", "library", "exports,@7"]
    );
    assert_eq!(parsed.image_version, None);
    assert!(parse_module_definition("names.def", b"library api\n", false).is_err());
}

#[test]
fn comments_can_start_immediately_after_a_token() {
    let parsed =
        parse_module_definition("comments.def", b"EXPORTS\nanswer;comment\n", false).unwrap();
    assert_eq!(common::specs(&parsed.exports), ["answer"]);
}

#[test]
fn semicolons_in_quoted_identifiers_are_preserved() {
    let parsed = parse_module_definition(
        "quotes.def",
        b"LIBRARY \"api;name\" ; comment\nEXPORTS \"answer;name\" ; comment\n",
        false,
    )
    .unwrap();
    assert_eq!(
        parsed.name.as_ref().map(|s| s.to_string()).as_deref(),
        Some("api;name")
    );
    assert_eq!(common::specs(&parsed.exports), ["answer;name"]);
}

/// lld-link 23 reads `== name` anywhere among an export's attributes,
/// the last one counting, and takes whatever token follows; EXPORTAS
/// takes the next token and ends the export.
#[test]
fn import_names_and_exportas_read_as_lld_link_reads_them() {
    for (definition, exports) in [
        ("EXPORTS\nfoo == bar\n", &["foo,==bar"][..]),
        ("EXPORTS\nfoo==bar\n", &["foo,==bar"]),
        (
            "EXPORTS\nfoo=int @3 NONAME == bar DATA\n",
            &["foo=int,@3,NONAME,DATA,==bar"],
        ),
        (
            "EXPORTS\nfoo == a == \"b c\" PRIVATE\n",
            &["foo,PRIVATE,==b c"],
        ),
        ("EXPORTS\nfoo == DATA\n", &["foo,==DATA"]),
        ("EXPORTS\nfoo ==\nbar\n", &["foo,==bar"]),
        ("EXPORTS\nfoo ==", &["foo"]),
        (
            "EXPORTS\nfoo EXPORTAS bar baz\n",
            &["foo,EXPORTAS,bar", "baz"],
        ),
        (
            "EXPORTS\nfoo @2 EXPORTAS\nNONAME\n",
            &["foo,@2,EXPORTAS,NONAME"],
        ),
        ("EXPORTS\nfoo == x EXPORTAS y\n", &["foo,==x,EXPORTAS,y"]),
        ("EXPORTS\nfoo exportas bar\n", &["foo", "exportas", "bar"]),
    ] {
        let parsed = parse_module_definition("api.def", definition.as_bytes(), false).unwrap();
        assert_eq!(common::specs(&parsed.exports), exports, "{definition:?}");
    }
    for definition in [
        "EXPORTS\nfoo EXPORTAS\n",
        "EXPORTS\nEXPORTAS foo\n",
        "EXPORTS\nfoo EXPORTAS y == x\n",
    ] {
        assert!(
            parse_module_definition("api.def", definition.as_bytes(), false).is_err(),
            "accepted {definition:?}"
        );
    }
}

/// GNU ld's `== name` names the export in the table; it ends the
/// export, after the ordinal, attributes and commas. EXPORTAS is
/// ld.lld's, which GNU ld lacks.
#[test]
fn gnu_import_names_rename_the_export() {
    for (definition, exports) in [
        ("EXPORTS\nfoo == bar\n", &["foo,EXPORTAS,bar"][..]),
        (
            "EXPORTS\nfoo=int @3, data, == bar baz\n",
            &["foo=int,@3,DATA,EXPORTAS,bar", "baz"],
        ),
        (
            "EXPORTS\nfoo == bar\n@fast@8\n",
            &["foo,EXPORTAS,bar", "@fast@8"],
        ),
        ("EXPORTS\nfoo == bar EXPORTAS baz\n", &["foo,EXPORTAS,baz"]),
        ("EXPORTS\nfoo EXPORTAS baz\n", &["foo,EXPORTAS,baz"]),
    ] {
        let parsed = parse_module_definition("api.def", definition.as_bytes(), true).unwrap();
        assert_eq!(common::specs(&parsed.exports), exports, "{definition:?}");
    }
    for definition in [
        "EXPORTS\nfoo == bar @3\n",
        "EXPORTS\nfoo == bar DATA\n",
        "EXPORTS\nfoo == bar, baz\n",
        "EXPORTS\nfoo ==\n",
        "EXPORTS\nfoo == ,\n",
    ] {
        assert!(
            parse_module_definition("api.def", definition.as_bytes(), true).is_err(),
            "accepted {definition:?}"
        );
    }
}

/// CONSTANT is an export attribute in both readers (upper case only under
/// lld-link, either case in GNU ld). DESCRIPTION takes one word or string
/// in GNU ld, which ignores it; lld-link 23 has no such directive.
#[test]
fn constant_and_description_read_as_each_reference_reads_them() {
    for (gnu, text, exports) in [
        (false, "EXPORTS\nfoo CONSTANT\n", &["foo,CONSTANT"][..]),
        (
            false,
            "EXPORTS\nfoo @3 CONSTANT DATA\n",
            &["foo,@3,DATA,CONSTANT"],
        ),
        (false, "EXPORTS\nfoo constant\n", &["foo", "constant"]),
        (true, "EXPORTS\nfoo constant\n", &["foo,CONSTANT"]),
        (true, "DESCRIPTION \"a b\"\nEXPORTS foo\n", &["foo"]),
        (true, "DESCRIPTION word\nEXPORTS foo\n", &["foo"]),
    ] {
        let parsed = parse_module_definition("api.def", text.as_bytes(), gnu).unwrap();
        assert_eq!(
            common::specs(&parsed.exports),
            exports,
            "{text:?} gnu={gnu}"
        );
    }
    for (gnu, text) in [
        (false, "DESCRIPTION \"a\"\nEXPORTS foo\n"),
        (true, "DESCRIPTION\nEXPORTS foo\n"),
        (true, "DESCRIPTION a b\n"),
    ] {
        assert!(
            parse_module_definition("api.def", text.as_bytes(), gnu).is_err(),
            "accepted {text:?} gnu={gnu}"
        );
    }
}

#[test]
fn gnu_single_quoted_identifiers_preserve_spaces_and_delimiters() {
    let definition = parse_module_definition(
        "q.def",
        b"LIBRARY 'my; lib.dll'\nEXPORTS 'f1' 'alias'='f2'\n",
        true,
    )
    .unwrap();
    assert_eq!(
        definition.name.as_ref().map(|s| s.to_string()).as_deref(),
        Some("my; lib.dll")
    );
    assert_eq!(common::specs(&definition.exports), ["f1", "alias=f2"]);
    assert!(parse_module_definition("q.def", b"LIBRARY 'unterminated\n", true).is_err());
    let lld = parse_module_definition("q.def", b"LIBRARY 'foo.dll'\n", false).unwrap();
    assert_eq!(
        lld.name.as_ref().map(|s| s.to_string()).as_deref(),
        Some("'foo.dll'")
    );
}

#[test]
fn gnu_code_and_data_directives_are_validated_without_changing_sections() {
    let definition = parse_module_definition(
        "s.def",
        b"CODE READ EXECUTE\nDATA READ WRITE SHARED\nEXPORTS f\n",
        true,
    )
    .unwrap();
    assert!(definition.directives.is_empty());
    assert_eq!(common::specs(&definition.exports), ["f"]);
    assert!(parse_module_definition("s.def", b"CODE READ EXECUTE\n", false).is_err());
    assert!(parse_module_definition("s.def", b"DATA READ WRITE\n", false).is_err());
}

#[test]
fn attributes_accept_only_the_exact_case_spellings_of_each_grammar() {
    for keyword in ["NONAME", "DATA", "PRIVATE", "CONSTANT"] {
        for mask in 0..1usize << keyword.len() {
            let word: String = keyword
                .bytes()
                .enumerate()
                .map(|(i, b)| {
                    char::from(if mask & (1 << i) == 0 {
                        b
                    } else {
                        b.to_ascii_lowercase()
                    })
                })
                .collect();
            for gnu in [false, true] {
                for quoted in [false, true] {
                    let spelling = if quoted {
                        format!("\"{word}\"")
                    } else {
                        word.clone()
                    };
                    let text = format!("EXPORTS f @1 {spelling}\n");
                    let parsed = parse_module_definition("case.def", text.as_bytes(), gnu).unwrap();
                    let attribute = !quoted
                        && (word == keyword || (gnu && word == keyword.to_ascii_lowercase()));
                    let expected = if attribute {
                        vec![format!("f,@1,{keyword}")]
                    } else {
                        vec!["f,@1".to_owned(), word.clone()]
                    };
                    assert_eq!(
                        common::specs(&parsed.exports),
                        expected,
                        "gnu={gnu}: {text}"
                    );
                }
            }
        }
    }
}

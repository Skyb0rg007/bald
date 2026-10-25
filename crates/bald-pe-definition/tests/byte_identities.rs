use bald_pe_definition::parse_module_definition;

#[test]
fn structured_exports_preserve_delimiters_and_byte_identities() {
    for gnu in [false, true] {
        for public in [
            b"a,b".as_slice(),
            b"a=b",
            b"a\xffb",
            b"a\x80b",
            "a\u{fffd}b".as_bytes(),
        ] {
            for target in [b"foo".as_slice(), b"a,b", b"a=b", b"a\xffb"] {
                let text = [
                    b"EXPORTS\n\"".as_slice(),
                    public,
                    b"\"=\"",
                    target,
                    b"\" @17 DATA PRIVATE\n",
                ]
                .concat();
                let definition = parse_module_definition("bytes.def", &text, gnu).unwrap();
                let request = &definition.exports[0];
                assert_eq!(request.name.as_slice(), public);
                assert_eq!(request.target.as_slice(), target);
                assert_eq!(request.ordinal, Some(17));
                assert!(request.data && request.private);
                assert!(!request.forwarder);
            }
        }
    }
    assert!(bald_pe_export_request::parse_export(b"a,b=foo", "command line").is_err());
}

#[test]
fn module_and_comment_bytes_do_not_require_utf8() {
    for gnu in [false, true] {
        let definition = parse_module_definition(
            "bytes.def",
            b"LIBRARY \"x\xff.dll\"\n; ignored \xff\nEXPORTS foo\n",
            gnu,
        )
        .unwrap();
        assert_eq!(definition.name.as_ref().unwrap().as_slice(), b"x\xff.dll");
        assert_eq!(
            definition.image_name(gnu, true).unwrap().as_slice(),
            b"x\xff.dll"
        );
        assert_eq!(definition.output_name().unwrap().as_slice(), b"x\xff.dll");
        assert_eq!(definition.exports[0].name.as_slice(), b"foo");
    }
    for text in [
        b"VERSION \xff\n".as_slice(),
        b"STACKSIZE \xff\n",
        b"EXPORTS \"a\0b\"\n",
    ] {
        assert!(parse_module_definition("bad.def", text, false).is_err());
    }
}

#[test]
fn gnu_unquoted_high_bytes_follow_bfd_lexical_boundaries() {
    let definition = parse_module_definition("bytes.def", b"EXPORTS a\x80b=foo\n", true).unwrap();
    assert_eq!(definition.exports.len(), 2);
    assert_eq!(definition.exports[0].name.as_slice(), b"a");
    assert_eq!(definition.exports[1].name.as_slice(), b"b");
    assert_eq!(definition.exports[1].target.as_slice(), b"foo");
    let definition = parse_module_definition("bytes.def", b"EXPORTS a\x80b=foo\n", false).unwrap();
    assert_eq!(definition.exports.len(), 1);
    assert_eq!(definition.exports[0].name.as_slice(), b"a\x80b");
}

#[test]
fn literal_renames_and_forwarders_keep_their_structured_roles() {
    let definition = parse_module_definition(
        "bytes.def",
        b"EXPORTS \"a,b\"=\"other.func\" @9 EXPORTAS \"x\xff=y\"\n",
        false,
    )
    .unwrap();
    let request = &definition.exports[0];
    assert!(request.forwarder);
    assert_eq!(request.table_name(), b"x\xff=y");
    assert_eq!(request.ordinal, Some(9));
    let definition =
        parse_module_definition("bytes.def", b"EXPORTS foo == \"a,b\"\n", false).unwrap();
    assert_eq!(definition.exports[0].import_name().unwrap(), b"a,b");
}

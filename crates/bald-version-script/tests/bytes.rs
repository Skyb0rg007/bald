use bald_version_script::{DynamicList, ExportVersion, VersionScript};

#[test]
fn raw_names_and_version_dependencies_preserve_exact_identity() {
    for lld in [false, true] {
        for name in [
            b"\xffchosen".as_slice(),
            b"chosen\xff",
            b"\xc3chosen",
            b"chosen\xc3",
            "chosené".as_bytes(),
        ] {
            let source_version = if lld {
                b"\"VER_\xff\"".as_slice()
            } else {
                b"VER_\xff"
            };
            let version = if lld {
                b"\"VER_\xff\"".as_slice()
            } else {
                b"VER_"
            };
            let bytes = [
                source_version,
                b" { global: \"",
                name,
                b"\"; local: *; }; CHILD {} ",
                source_version,
                b";",
            ]
            .concat();
            let script = VersionScript::parse_bytes_with(&bytes, lld).unwrap();
            assert_eq!(script.nodes[0].name.as_ref().unwrap().as_slice(), version);
            assert_eq!(script.nodes[1].parents[0].as_slice(), version);
            assert_eq!(script.classify(name), Some(ExportVersion::Node(0)));
            assert_eq!(script.classify(b"chosen"), None);
            let qualified = [name, b"@@", version].concat();
            assert_eq!(script.classify(&qualified), Some(ExportVersion::Node(0)));
            let (exact, node, first) = script.exact_globals().next().unwrap();
            assert_eq!(exact, name);
            assert_eq!(node.unwrap(), version);
            assert!(first);
            let mut list = DynamicList::default();
            list.add_bytes_for(&[b"{ \"".as_slice(), name, b"\"; };"].concat(), lld)
                .unwrap();
            assert!(list.matches(name, false));
            assert!(!list.matches(b"chosen", false));
        }
    }
}

#[test]
fn raw_quoted_globs_keep_frontend_and_exact_priority() {
    for lld in [false, true] {
        let bytes = b"V { global: \"chosen\xff*\"; local: *; };";
        let script = VersionScript::parse_bytes_with(bytes, lld).unwrap();
        assert_eq!(
            script.classify(b"chosen\xfftail"),
            if lld {
                Some(ExportVersion::Node(0))
            } else {
                None
            }
        );
        assert_eq!(script.classify(b"chosen\xef\xbf\xbdtail"), None);
        let literal =
            VersionScript::parse_bytes_with(b"V { global: \"chosen\xff*\"; local: *; };", lld)
                .unwrap();
        assert_eq!(
            literal.classify(b"chosen\xff*"),
            Some(ExportVersion::Node(0))
        );
        assert_eq!(
            literal.classify(b"chosen\xfftail"),
            if lld {
                Some(ExportVersion::Node(0))
            } else {
                None
            }
        );
    }
    assert!(
        VersionScript::parse_bytes_with(
            b"V { global: \"f\xff\"; }; OTHER { local: \"f\xfe\"; };",
            false
        )
        .is_ok()
    );
    assert!(
        VersionScript::parse_bytes_with(
            b"V { global: \"f\xff\"; }; OTHER { local: \"f\xff\"; };",
            false
        )
        .is_err()
    );
}

#[test]
fn raw_cpp_literal_fallback_uses_the_same_identity_as_export_selection() {
    for lld in [false, true] {
        let script = VersionScript::parse_bytes_with(
            b"V { global: extern \"C++\" { \"f\xff\"; }; local: *; };",
            lld,
        )
        .unwrap();
        assert_eq!(script.classify(b"f\xff"), Some(ExportVersion::Node(0)));
        assert_eq!(script.classify(b"f\xef\xbf\xbd"), None);
    }
}

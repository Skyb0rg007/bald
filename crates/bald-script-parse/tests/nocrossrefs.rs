use bald_script_parse::parse_linking_bytes_for;

fn names(text: &[u8], lld: bool) -> Vec<Vec<u8>> {
    let script = parse_linking_bytes_for(text, None, false, lld).unwrap();
    script.no_cross_refs[0]
        .sections
        .iter()
        .map(|name| name.as_bytes().to_vec())
        .collect()
}

#[test]
fn cross_reference_lists_preserve_frontend_token_identities() {
    for command in ["NOCROSSREFS", "NOCROSSREFS_TO"] {
        for (operands, gnu, lld) in [
            (".a,.b", vec![".a,.b"], vec![".a", ",", ".b"]),
            (".a, .b", vec![".a,", ".b"], vec![".a", ",", ".b"]),
            (".a ,.b", vec![".a", ".b"], vec![".a", ",", ".b"]),
            (".a , .b", vec![".a", ".b"], vec![".a", ",", ".b"]),
            (".a .b ,", vec![".a", ".b"], vec![".a", ".b", ","]),
            (".a .b,", vec![".a", ".b,"], vec![".a", ".b", ","]),
            ("\".a,.b\" .c", vec![".a,.b", ".c"], vec![".a,.b", ".c"]),
            (
                ".a/* boundary */,.b",
                vec![".a", ".b"],
                vec![".a", ",", ".b"],
            ),
        ] {
            let text = format!("{command}({operands})");
            for (frontend, expected) in [(false, gnu), (true, lld)] {
                let expected: Vec<Vec<u8>> =
                    expected.iter().map(|s| s.as_bytes().to_vec()).collect();
                assert_eq!(
                    names(text.as_bytes(), frontend),
                    expected,
                    "{text} lld={frontend}"
                );
            }
        }
        for operands in [",", ", .a .b", ",.a .b", ".a , , .b", ".a , ,"] {
            let text = format!("{command}({operands})");
            assert!(
                parse_linking_bytes_for(text.as_bytes(), None, false, false).is_err(),
                "{text}"
            );
            assert!(
                parse_linking_bytes_for(text.as_bytes(), None, false, true).is_ok(),
                "{text}"
            );
        }
        for lld in [false, true] {
            assert!(names(format!("{command}()").as_bytes(), lld).is_empty());
            assert_eq!(
                names(format!("{command}(\".a,\u{fffd}\" \".b\")").as_bytes(), lld)[0],
                ".a,\u{fffd}".as_bytes()
            );
            assert_eq!(
                names(
                    format!("{command}(\".a,")
                        .bytes()
                        .chain([255])
                        .chain(b"\" .b)".iter().copied())
                        .collect::<Vec<_>>()
                        .as_slice(),
                    lld
                )[0],
                b".a,\xff"
            );
        }
    }
}

#[test]
fn lld_leading_comma_remains_the_directional_destination() {
    for text in [
        b"NOCROSSREFS_TO(,.other .text)".as_slice(),
        b"NOCROSSREFS_TO(, .other .text)",
    ] {
        assert_eq!(
            names(text, true),
            [b",".to_vec(), b".other".to_vec(), b".text".to_vec()]
        );
    }
}

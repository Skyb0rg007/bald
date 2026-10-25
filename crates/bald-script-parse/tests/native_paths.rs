#![cfg(unix)]
use bald_script_parse::parse_linking_bytes_for;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[test]
fn file_directives_and_include_preserve_every_native_byte() {
    for lld in [false, true] {
        let load = |name: &Path| {
            assert_eq!(name.as_os_str().as_bytes(), b"sub\xff.ld");
            Ok(b"GROUP(\"first\xc3.o\" AS_NEEDED(\"second\xff.o\")) SEARCH_DIR(\"dir\xff\", \"unicode\xc3\xa9\")".to_vec())
        };
        let text = b"/*\xff ignored*/ INPUT(plain.o \"literal\xff.o\") INCLUDE \"sub\xff.ld\"";
        let script = parse_linking_bytes_for(text, Some(&load), false, lld).unwrap();
        let paths: Vec<_> = script
            .inputs
            .iter()
            .map(|item| item.path.as_os_str().as_bytes())
            .collect();
        assert_eq!(
            paths,
            [
                b"plain.o".as_slice(),
                b"literal\xff.o",
                b"first\xc3.o",
                b"second\xff.o"
            ]
        );
        assert!(script.inputs[3].as_needed);
        assert_eq!(script.inputs[2].group, script.inputs[3].group);
        assert_ne!(script.inputs[2].group, 0);
        assert_eq!(script.search_dirs[0].as_os_str().as_bytes(), b"dir\xff");
        assert_eq!(
            script.search_dirs[1].as_os_str().as_bytes(),
            b"unicode\xc3\xa9"
        );
    }
}

#[test]
fn rooted_paths_and_unterminated_comments_keep_their_grammar() {
    let script = parse_linking_bytes_for(b"INPUT(=\"dir/\xff.o\")", None, false, false).unwrap();
    assert_eq!(script.inputs[0].path.as_os_str().as_bytes(), b"=dir/\xff.o");
    assert!(parse_linking_bytes_for(b"INPUT(\"raw\xff.o\") /*\xff", None, false, false).is_err());
}

#[test]
fn unquoted_high_bytes_follow_the_frontend_token_boundaries() {
    for lld in [false, true] {
        let script = parse_linking_bytes_for(b"INPUT(prefix\xff.o)", None, false, lld).unwrap();
        let paths: Vec<_> = script
            .inputs
            .iter()
            .map(|input| input.path.as_os_str().as_bytes())
            .collect();
        let expected = if lld {
            vec![b"prefix".as_slice(), b"\xff", b".o"]
        } else {
            vec![b"prefix".as_slice(), b".o"]
        };
        assert_eq!(paths, expected);
        assert_eq!(script.warnings.is_empty(), lld);
    }
}

#[test]
fn filename_support_does_not_replace_invalid_symbolic_identities() {
    for source in [
        b"ENTRY(\"raw\xff\")".as_slice(),
        b"VERSION { V { global: \"raw\xff\"; }; }",
        b"SECTIONS { .text : { ASCIZ \"raw\xff\" } }",
    ] {
        assert!(parse_linking_bytes_for(source, None, false, false).is_err());
    }
    let source =
        b"VERSION { /*\xff ignored*/ V { global: plain; local: *; }; } INPUT(\"raw\xff.o\")";
    let script = parse_linking_bytes_for(source, None, false, false).unwrap();
    assert_eq!(script.inputs[0].path.as_os_str().as_bytes(), b"raw\xff.o");
    assert!(script.version[0].contains("plain"));
}

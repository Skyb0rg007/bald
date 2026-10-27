use bald_script_parse::{parse_linking_bytes_for, parse_linking_for};
use bald_script_sections::{Command, SecCommand};

fn parse(source: &str, lld: bool) -> bald_error::Result<bald_script_types::Script> {
    parse_linking_for(source, None, false, lld)
}

#[test]
fn search_dir_has_one_filename_with_frontend_tokenization() {
    for lld in [false, true] {
        for source in [
            "SEARCH_DIR()",
            "SEARCH_DIR(a b)",
            "SEARCH_DIR(\"a\",\"b\")",
            "SEARCH_DIR(\"a\" \"b\")",
        ] {
            assert!(parse(source, lld).is_err(), "{source}");
        }
        assert_eq!(
            parse("SEARCH_DIR(\"\") SEARCH_DIR(\"a,b\")", lld)
                .unwrap()
                .search_dirs,
            [std::path::PathBuf::new(), "a,b".into()]
        );
    }
    assert_eq!(
        parse("SEARCH_DIR(a,b)", false).unwrap().search_dirs,
        [std::path::PathBuf::from("a,b")]
    );
    assert!(parse("SEARCH_DIR(a,b)", true).is_err());
    assert!(parse("SEARCH_DIR(,)", false).is_err());
    assert_eq!(
        parse("SEARCH_DIR(,)", true).unwrap().search_dirs,
        [std::path::PathBuf::from(",")]
    );
    assert_eq!(
        parse("SEARCH_DIR(a=b)", false).unwrap().search_dirs,
        [std::path::PathBuf::from("a=b")]
    );
}

#[cfg(unix)]
#[test]
fn search_dir_keeps_quoted_native_bytes() {
    use std::os::unix::ffi::OsStrExt;
    for lld in [false, true] {
        let script =
            parse_linking_bytes_for(b"SEARCH_DIR(\"raw\xff,dir\")", None, false, lld).unwrap();
        assert_eq!(script.search_dirs[0].as_os_str().as_bytes(), b"raw\xff,dir");
    }
}

#[test]
fn extern_grammar_is_frontend_specific() {
    for source in [
        "EXTERN()",
        "EXTERN(,)",
        "EXTERN(,anchor)",
        "EXTERN(anchor,)",
        "EXTERN(anchor,,anchor)",
    ] {
        assert!(parse(source, false).is_err(), "{source}");
        assert!(parse(source, true).is_ok(), "{source}");
    }
    for lld in [false, true] {
        let script =
            parse_linking_bytes_for(b"EXTERN(anchor,\"raw\xff\" another)", None, false, lld)
                .unwrap();
        assert_eq!(
            script
                .externs
                .iter()
                .map(|name| name.as_bytes())
                .collect::<Vec<_>>(),
            [b"anchor".as_slice(), b"raw\xff", b"another"]
        );
    }
}

#[test]
fn as_needed_requires_list_context_and_unquoted_keyword() {
    for lld in [false, true] {
        for source in ["AS_NEEDED()", "AS_NEEDED(input.o)", "INPUT(AS_NEEDED)"] {
            assert!(parse(source, lld).is_err(), "{source}");
        }
        let script = parse(
            "INPUT(\"AS_NEEDED\") GROUP(\"./AS_NEEDED\") INPUT(AS_NEEDED(\"AS_NEEDED\"))",
            lld,
        )
        .unwrap();
        assert_eq!(
            script
                .inputs
                .iter()
                .map(|input| input.path.to_str().unwrap())
                .collect::<Vec<_>>(),
            ["AS_NEEDED", "./AS_NEEDED", "AS_NEEDED"]
        );
        assert!(!script.inputs[0].as_needed);
        assert!(!script.inputs[1].as_needed);
        assert!(script.inputs[2].as_needed);
    }
}

#[test]
fn quoted_top_commands_remain_symbol_or_section_names() {
    for lld in [false, true] {
        for source in [
            "\"ENTRY\"(_start)",
            "\"EXTERN\"(_start)",
            "\"INPUT\"(entry.o)",
            "\"SEARCH_DIR\"(dir)",
            "\"SECTIONS\" {}",
            "\"PHDRS\" {}",
            "\"OUTPUT\"(name)",
        ] {
            assert!(parse(source, lld).is_err(), "{source}");
        }
        assert!(parse("\"ENTRY\" = 7; \"INPUT\" = 9;", lld).is_ok());
        let script = parse(
            "SECTIONS { \"ENTRY\" : { \"BYTE\"(.data) \"INCLUDE\"(.text) } }",
            lld,
        )
        .unwrap();
        let sections = script.sections.unwrap();
        let Command::Output(output) = &sections.commands()[0] else {
            panic!()
        };
        assert_eq!(output.name.as_bytes(), b"ENTRY");
        assert!(
            output
                .body
                .iter()
                .all(|command| matches!(command, SecCommand::Input(_)))
        );
    }
}

#[test]
fn nested_as_needed_cardinality_and_dispatch_match_frontend() {
    assert!(parse("INPUT(AS_NEEDED())", false).is_err());
    assert!(parse("INPUT(AS_NEEDED())", true).is_ok());
    assert!(parse("INPUT(AS_NEEDED(AS_NEEDED(extra.o)))", false).is_ok());
    assert!(parse("INPUT(AS_NEEDED(AS_NEEDED(extra.o)))", true).is_err());
}

#[test]
fn file_lists_preserve_frontend_comma_identities() {
    let gnu = parse("INPUT(a,b) GROUP(\"a\", \"b\")", false).unwrap();
    assert_eq!(
        gnu.inputs
            .iter()
            .map(|input| input.path.to_str().unwrap())
            .collect::<Vec<_>>(),
        ["a,b", "a", "b"]
    );
    let lld = parse("INPUT(a,b) GROUP(\"a\", \"b\")", true).unwrap();
    assert_eq!(
        lld.inputs
            .iter()
            .map(|input| input.path.to_str().unwrap())
            .collect::<Vec<_>>(),
        ["a", ",", "b", "a", ",", "b"]
    );
    for source in ["INPUT(,)", "INPUT(,a)", "INPUT(a ,)", "INPUT(a , , b)"] {
        assert!(parse(source, false).is_err(), "{source}");
        assert!(parse(source, true).is_ok(), "{source}");
    }
}

#[test]
fn quoted_body_keywords_remain_input_names_after_dispatch() {
    for lld in [false, true] {
        for keyword in [
            "KEEP",
            "PROVIDE",
            "PROVIDE_HIDDEN",
            "HIDDEN",
            "ASSERT",
            "BYTE",
            "SHORT",
            "LONG",
            "QUAD",
            "SQUAD",
            "ASCIZ",
            "LINKER_VERSION",
            "FILL",
            "CONSTRUCTORS",
            "CREATE_OBJECT_SYMBOLS",
            "INCLUDE",
            "",
        ] {
            let source = format!(
                "SECTIONS {{ .text : {{ /* leading */ \"{keyword}\" /* trailing */ (.data) }} }}"
            );
            let script = parse(&source, lld).unwrap();
            let sections = script.sections.unwrap();
            let Command::Output(output) = &sections.commands()[0] else {
                panic!()
            };
            assert_eq!(output.body.len(), 1, "{keyword}");
            assert!(matches!(&output.body[0], SecCommand::Input(_)), "{keyword}");
        }
    }
}

#[test]
fn body_include_probe_preserves_quoted_assignments_and_real_includes() {
    for lld in [false, true] {
        let load = |path: &std::path::Path| {
            assert_eq!(path, std::path::Path::new("child.ld"));
            Ok(b"BYTE(7)".to_vec())
        };
        let source =
            "SECTIONS { .text : { \"INCLUDE\" = 3; INCLUDE /* quoted operand */ \"child.ld\" } }";
        let script = parse_linking_for(source, Some(&load), false, lld).unwrap();
        let sections = script.sections.unwrap();
        let Command::Output(output) = &sections.commands()[0] else {
            panic!()
        };
        assert!(
            matches!(&output.body[0], SecCommand::Assign(assign) if assign.name.as_bytes() == b"INCLUDE")
        );
        assert!(matches!(&output.body[1], SecCommand::Data(data) if data.size == 1));
    }
}

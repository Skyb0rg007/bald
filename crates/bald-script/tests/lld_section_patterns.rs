use bald_script::parse_linking_for;
use bald_script_sections::{Command, SecCommand};

#[test]
fn unquoted_section_patterns_use_llvm_classes_and_validation() {
    for (pattern, yes, no) in [
        (".q[[:alpha:]]", b".qa]".as_slice(), b".qa".as_slice()),
        (".q[!]", b".q[".as_slice(), b".qaa".as_slice()),
    ] {
        let source = format!("SECTIONS {{ .out : {{ *({pattern}) }} }}");
        let script = parse_linking_for(&source, None, false, true).unwrap();
        let Command::Output(section) = &script.sections.as_ref().unwrap().commands()[0] else {
            panic!("missing output")
        };
        let SecCommand::Input(spec) = &section.body[0] else {
            panic!("missing selector")
        };
        assert!(spec.sections[0].matches(yes), "{pattern}");
        assert!(!spec.sections[0].matches(no), "{pattern}");
    }
    for pattern in [".q[b-a]", ".q[", ".q[]", "[a"] {
        let source = format!("SECTIONS {{ .out : {{ *({pattern}) }} }}");
        assert!(
            parse_linking_for(&source, None, false, true).is_err(),
            "{pattern}"
        );
        assert!(
            parse_linking_for(&source, None, false, false).is_ok(),
            "{pattern}"
        );
    }
}

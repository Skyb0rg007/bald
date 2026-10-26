use bald_script_parse::parse_linking_for;

#[test]
fn phdr_lists_reject_empty_declarations_and_require_terminators() {
    for lld in [false, true] {
        for included in [false, true] {
            for (declarations, valid) in [
                ("", true),
                (" /* ; */ ", true),
                ("text PT_LOAD;", true),
                ("text PT_LOAD; meta PT_NULL;", true),
                ("text PT_LOAD;/* ; */meta PT_NULL;", true),
                ("\";\" PT_LOAD;", true),
                (";", false),
                (";text PT_LOAD;", false),
                ("text PT_LOAD;;", false),
                ("text PT_LOAD; ; meta PT_NULL;", false),
                ("text PT_LOAD;/* comment */;meta PT_NULL;", false),
                ("text PT_LOAD", false),
                ("text PT_LOAD; meta PT_NULL", false),
            ] {
                let text =
                    format!("PHDRS {{ {declarations} }} SECTIONS {{ .text : {{ BYTE(1) }} }}");
                let load = |_: &std::path::Path| Ok(text.as_bytes().to_vec());
                let source = if included { "INCLUDE child.ld" } else { &text };
                let result = parse_linking_for(source, Some(&load), false, lld);
                assert_eq!(
                    result.is_ok(),
                    valid,
                    "lld={lld}, include={included}, {declarations:?}: {result:?}"
                );
            }
        }
    }
}

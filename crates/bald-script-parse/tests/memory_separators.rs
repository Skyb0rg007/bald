use bald_script_parse::parse_linking_for;

const RAM: &str = "ram : ORIGIN = 0x400000, LENGTH = 0x10000";
const OTHER: &str = "other : ORIGIN = 0x800000, LENGTH = 0x10000";

#[test]
fn memory_declaration_separators_follow_frontend_grammar() {
    for lld in [false, true] {
        for body in [
            ";".into(),
            ",".into(),
            format!("; {RAM}"),
            format!(", {RAM}"),
            format!("{RAM};"),
            format!("{RAM},"),
            format!("{RAM}; {OTHER}"),
            format!("{RAM},, {OTHER}"),
            format!("{RAM} , /* gap */ , {OTHER}"),
        ] {
            assert!(
                parse_linking_for(&format!("MEMORY {{ {body} }}"), None, false, lld).is_err(),
                "lld={lld}: {body}"
            );
        }
        for body in [
            String::new(),
            RAM.into(),
            format!("{RAM} /* gap */ {OTHER}"),
        ] {
            assert!(
                parse_linking_for(&format!("MEMORY {{ {body} }}"), None, false, lld).is_ok(),
                "lld={lld}: {body}"
            );
        }
        let body = format!("MEMORY {{ {RAM} , /* gap */ {OTHER} }}");
        assert_eq!(parse_linking_for(&body, None, false, lld).is_ok(), !lld);
    }
}

#[test]
fn memory_include_keeps_its_declaration_list_boundaries() {
    for lld in [false, true] {
        for (body, accepted) in [
            (RAM.to_owned(), true),
            (format!("{RAM},"), false),
            (format!("; {RAM}"), false),
        ] {
            let load = |_: &std::path::Path| Ok(body.as_bytes().to_vec());
            let text = format!("MEMORY {{ INCLUDE regions.ld {OTHER} }}");
            assert_eq!(
                parse_linking_for(&text, Some(&load), false, lld).is_ok(),
                accepted,
                "lld={lld}: {body}"
            );
        }
        let load = |_: &std::path::Path| Ok(RAM.as_bytes().to_vec());
        assert!(
            parse_linking_for("MEMORY { INCLUDE regions.ld ; }", Some(&load), false, lld).is_err()
        );
    }
}

#[test]
fn gnu_comma_may_precede_an_empty_include() {
    let load = |_: &std::path::Path| Ok(Vec::new());
    let text = format!("MEMORY {{ {RAM}, INCLUDE empty.ld }}");
    assert!(parse_linking_for(&text, Some(&load), false, false).is_ok());
    assert!(parse_linking_for(&text, Some(&load), false, true).is_err());
}

#[test]
fn gnu_comma_may_follow_an_include_declaration() {
    for contents in ["", RAM] {
        let load = |_: &std::path::Path| Ok(contents.as_bytes().to_vec());
        for lld in [false, true] {
            let text = format!("MEMORY {{ INCLUDE regions.ld , /* gap */ {OTHER} }}");
            assert_eq!(
                parse_linking_for(&text, Some(&load), false, lld).is_ok(),
                !lld
            );
            assert!(
                parse_linking_for("MEMORY { INCLUDE regions.ld , }", Some(&load), false, lld)
                    .is_err()
            );
        }
    }
}

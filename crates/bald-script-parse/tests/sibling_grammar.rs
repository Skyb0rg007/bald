use bald_script_parse::parse_linking_for;

#[test]
fn sections_reject_standalone_semicolons_but_bodies_and_top_level_accept_them() {
    for lld in [false, true] {
        for text in [
            "SECTIONS { ; }",
            "SECTIONS { ; .text : { *(.text) } }",
            "SECTIONS { x = 1; ; }",
            "SECTIONS { .text : { *(.text) } ; }",
        ] {
            assert!(
                parse_linking_for(text, None, false, lld).is_err(),
                "{text}, {lld}"
            );
        }
        for text in [
            "; SECTIONS { .text : { ; *(.text) ; } } ;",
            "SECTIONS { /DISCARD/ : { ; *(.discard) ; } }",
            "SECTIONS { x = 1; .text : { *(.text) } }",
        ] {
            parse_linking_for(text, None, false, lld)
                .unwrap_or_else(|e| panic!("{text}, {lld}: {e}"));
        }
    }
}

#[test]
fn common_allocation_and_empty_input_lists_follow_the_frontend() {
    assert!(parse_linking_for("INHIBIT_COMMON_ALLOCATION", None, false, true).is_err());
    assert!(
        parse_linking_for("INHIBIT_COMMON_ALLOCATION", None, false, false)
            .unwrap()
            .inhibit_common
    );
    for text in [
        "INPUT()",
        "GROUP()",
        "INPUT(AS_NEEDED())",
        "GROUP(AS_NEEDED())",
    ] {
        assert!(
            parse_linking_for(text, None, false, false).is_err(),
            "{text}"
        );
        assert!(parse_linking_for(text, None, false, true).is_ok(), "{text}");
    }
    for lld in [false, true] {
        for text in ["INPUT(a.o)", "GROUP(a.o)", "INPUT(AS_NEEDED(a.o))"] {
            assert_eq!(
                parse_linking_for(text, None, false, lld)
                    .unwrap()
                    .inputs
                    .len(),
                1
            );
        }
    }
}

#[test]
fn lld_insert_is_an_immediate_sections_trailer() {
    for text in [
        "INSERT AFTER .text;",
        "x = 1; INSERT AFTER .text;",
        "SECTIONS { .new : { *(.new) } } ; INSERT AFTER .text;",
        "SECTIONS {} ENTRY(_start) INSERT AFTER .text;",
        "SECTIONS {} INSERT AFTER .text; INSERT BEFORE .data;",
    ] {
        assert!(
            parse_linking_for(text, None, false, true).is_err(),
            "{text}"
        );
        assert!(
            parse_linking_for(text, None, false, false).is_ok(),
            "{text}"
        );
    }
    for lld in [false, true] {
        for text in [
            "SECTIONS { .new : { *(.new) } } INSERT AFTER .text;",
            "SECTIONS {} /* whitespace and comments are allowed */ INSERT BEFORE .data;",
        ] {
            assert!(parse_linking_for(text, None, false, lld).is_ok(), "{text}");
        }
    }
}

use bald_pe_incr_refs::policy::fixed_position;

#[test]
fn fixed_sections_require_the_full_prefix_and_list_boundary() {
    for name in [".CRT$", ".CRT$XCU", ".rtc$IAA", ".tls$M"] {
        assert!(fixed_position(name.as_bytes()), "{name}");
    }
    for list in [".ctors", ".dtors", ".init_array", ".fini_array"] {
        assert!(fixed_position(list.as_bytes()));
        assert!(fixed_position(format!("{list}.123").as_bytes()));
        assert!(!fixed_position(format!("{list}_extra").as_bytes()));
        assert!(!fixed_position(&list.as_bytes()[1..]));
    }
    for name in [
        "", ".", ".CRT", ".CRTX", ".rtc", ".tls", ".text", ".rdata", "xctors",
    ] {
        assert!(!fixed_position(name.as_bytes()), "{name}");
    }
}

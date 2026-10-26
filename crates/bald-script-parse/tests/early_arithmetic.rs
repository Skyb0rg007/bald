use bald_script_parse::parse_linking_for;

fn script(expression: &str, inside: bool) -> String {
    let assignment = format!("chosen = {expression};");
    format!(
        "absolute = 0x400000; defined = 3; SECTIONS {{ . = 0x400000; .text : {{ start = .; *(.text) {} }} {} forward = 3; }}",
        if inside { &assignment } else { "" },
        if inside { "" } else { &assignment }
    )
}

#[test]
fn assignments_check_arithmetic_before_final_placement() {
    for lld in [false, true] {
        for inside in [false, true] {
            for expression in [
                "1 / .",
                "1 % .",
                "3 / ABSOLUTE(.)",
                "3 / (. - start)",
                "1 / start",
            ] {
                let error =
                    parse_linking_for(&script(expression, inside), None, false, lld).unwrap_err();
                assert!(
                    error.to_string().contains("by zero"),
                    "{expression}: {error}"
                );
            }
            for expression in [
                "1 / (. + 1)",
                "1 % (. + 1)",
                ". / 2",
                "3 / 2",
                "1 / absolute",
                "1 / defined",
                "0 ? 1 / . : 3",
                "1 ? 3 : 1 / .",
                "1 / object_from_input",
                "1 / ALIGNOF(.text)",
                "1 / CONSTANT(MAXPAGESIZE)",
            ] {
                parse_linking_for(&script(expression, inside), None, false, lld).unwrap();
            }
            for expression in [
                "1 / forward",
                "0 && (1 / .)",
                "1 || (1 / .)",
                "1 / SIZEOF(.text)",
                "1 / SIZEOF_HEADERS",
            ] {
                let accepted = match expression {
                    "1 / forward" | "1 / SIZEOF(.text)" | "1 / SIZEOF_HEADERS" => !lld,
                    _ => lld,
                };
                assert_eq!(
                    parse_linking_for(&script(expression, inside), None, false, lld).is_ok(),
                    accepted,
                    "lld={lld} {expression}"
                );
            }
        }
    }
}

#[test]
fn unused_provide_arithmetic_remains_deferred() {
    for lld in [false, true] {
        parse_linking_for(
            "SECTIONS { .text : { *(.text) } PROVIDE(unused = 1 / .); }",
            None,
            false,
            lld,
        )
        .unwrap();
    }
}

struct LinkInputs(bool);
impl bald_script_early::Inputs for LinkInputs {
    fn symbol(&self, name: &[u8], body: bool) -> Option<u64> {
        match name {
            b"absolute_input" | b"defsym_input" => Some(3),
            b"section_input" if body || self.0 => Some(0),
            _ => None,
        }
    }
    fn defined(&self, name: &[u8]) -> bool {
        matches!(name, b"absolute_input" | b"defsym_input" | b"section_input")
    }
    fn max_page_size(&self) -> u64 {
        4096
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
}

#[test]
fn link_values_and_required_provides_complete_the_early_pass() {
    for lld in [false, true] {
        let parsed = parse_linking_for(
            "SECTIONS { .text : { *(.text) } PROVIDE(chosen = 1 / .); }",
            None,
            false,
            lld,
        )
        .unwrap();
        let sections = parsed.sections.unwrap();
        assert!(sections.check_assignment_arithmetic);
        assert_eq!(
            bald_script_early::check(&sections, lld, &|_| true, Some(&LinkInputs(lld))).is_err(),
            lld
        );
        assert!(
            bald_script_early::check(&sections, lld, &|a| !a.provide, Some(&LinkInputs(lld)))
                .is_ok()
        );
        for expression in [
            "1 / absolute_input",
            "1 / defsym_input",
            "DEFINED(absolute_input) ? 3 : 1 / .",
            "1 / CONSTANT(MAXPAGESIZE)",
        ] {
            let parsed = parse_linking_for(&script(expression, false), None, false, lld).unwrap();
            assert!(
                bald_script_early::check(
                    parsed.sections.as_ref().unwrap(),
                    lld,
                    &|_| true,
                    Some(&LinkInputs(lld))
                )
                .is_ok()
            );
        }
        for inside in [false, true] {
            let parsed =
                parse_linking_for(&script("1 / section_input", inside), None, false, lld).unwrap();
            assert_eq!(
                bald_script_early::check(
                    parsed.sections.as_ref().unwrap(),
                    lld,
                    &|_| true,
                    Some(&LinkInputs(lld))
                )
                .is_err(),
                inside || lld
            );
        }
    }
}

#[test]
fn lld_checks_unplaced_script_values_before_resolving_their_offsets() {
    for expr in ["1 / early", "1 / (early - 1)"] {
        let source = format!("early = . + 1; chosen = {expr};");
        assert!(parse_linking_for(&source, None, false, true).is_err());
    }
    for source in [
        "early = 1 ? 3 : .; chosen = 1 / early;",
        "a = 3; b = a; chosen = 1 / b;",
    ] {
        parse_linking_for(source, None, false, true).unwrap();
    }
}

#[test]
fn gnu_section_queries_defer_when_their_absolute_address_is_needed() {
    for inside in [false, true] {
        for expression in [
            "1 / ADDR(.text)",
            "1 / ABSOLUTE(ADDR(.text))",
            "1 / (ABSOLUTE(ADDR(.text)) - 1)",
            "1 / SIZEOF(.text)",
            "1 / ALIGNOF(.text)",
        ] {
            let rejected = inside && expression == "1 / ADDR(.text)";
            assert_eq!(
                parse_linking_for(&script(expression, inside), None, false, false).is_err(),
                rejected,
                "inside={inside} {expression}"
            );
        }
    }
}

#[test]
fn lld_initial_section_address_phases_preserve_arithmetic_diagnostics() {
    for inside in [false, true] {
        for minus in 0..5 {
            let expression = format!("1 / (ABSOLUTE(ADDR(.text)) - {minus})");
            assert_eq!(
                parse_linking_for(&script(&expression, inside), None, false, true).is_err(),
                minus <= 1
            );
        }
    }
}
struct PartialInputs;
impl bald_script_early::Inputs for PartialInputs {
    fn symbol(&self, name: &[u8], _: bool) -> Option<u64> {
        (name == b"section_input").then_some(0)
    }
    fn defined(&self, _: &[u8]) -> bool {
        false
    }
    fn max_page_size(&self) -> u64 {
        4096
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
    fn relocatable(&self) -> bool {
        true
    }
}
#[test]
fn gnu_partial_body_size_queries_have_an_early_zero_value() {
    for inside in [false, true] {
        let parsed =
            parse_linking_for(&script("1 / SIZEOF(.text)", inside), None, false, false).unwrap();
        assert_eq!(
            bald_script_early::check(
                parsed.sections.as_ref().unwrap(),
                false,
                &|_| true,
                Some(&PartialInputs)
            )
            .is_err(),
            inside
        );
    }
}

#[test]
fn gnu_partial_input_offsets_are_checked_even_outside_section_bodies() {
    let parsed =
        parse_linking_for(&script("1 / section_input", false), None, false, false).unwrap();
    assert!(
        bald_script_early::check(
            parsed.sections.as_ref().unwrap(),
            false,
            &|_| true,
            Some(&PartialInputs)
        )
        .is_err()
    );
}

struct DifferentSections(bool);
impl bald_script_early::Inputs for DifferentSections {
    fn symbol(&self, name: &[u8], _: bool) -> Option<u64> {
        matches!(name, b"a" | b"b" | b"alias_a").then_some(0)
    }
    fn defined(&self, _: &[u8]) -> bool {
        false
    }
    fn max_page_size(&self) -> u64 {
        4096
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
    fn relocatable(&self) -> bool {
        self.0
    }
    fn input_section(&self, name: &[u8]) -> Option<(usize, usize)> {
        match name {
            b"a" | b"alias_a" => Some((0, 0)),
            b"b" => Some((0, 1)),
            _ => None,
        }
    }
}
#[test]
fn whole_gnu_links_defer_distinct_unresolved_input_section_bases() {
    for (expression, whole_error) in [("1 / (a - b)", false), ("1 / (a - alias_a)", true)] {
        let parsed = parse_linking_for(&script(expression, true), None, false, false).unwrap();
        for partial in [false, true] {
            assert_eq!(
                bald_script_early::check(
                    parsed.sections.as_ref().unwrap(),
                    false,
                    &|_| true,
                    Some(&DifferentSections(partial))
                )
                .is_err(),
                partial || whole_error
            );
        }
    }
}

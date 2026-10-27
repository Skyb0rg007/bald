use bald_script_early::{Defined, Inputs, observe_definitions};
use bald_script_expr::Assign;
struct View(Vec<Defined>);
impl Inputs for View {
    fn symbol(&self, _: &[u8], _: bool) -> Option<u64> {
        Some(3)
    }
    fn defined(&self, _: &[u8]) -> bool {
        true
    }
    fn defined_at(&self, name: &[u8], assignment: &Assign) -> bool {
        self.0
            .iter()
            .find(|fact| fact.assignment == Some(assignment.id) && fact.name == name)
            .map_or_else(|| self.defined(name), |fact| fact.value)
    }
    fn max_page_size(&self) -> u64 {
        4096
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
}
fn sections(name: &[u8], body: bool) -> bald_script_sections::Sections {
    let expression = [b"chosen = DEFINED(\"".as_slice(), name, b"\") ? 3 : 1 / .;"].concat();
    let text = if body {
        [b"SECTIONS { .text : {".as_slice(), &expression, b"} }"].concat()
    } else {
        expression
    };
    bald_script_parse::parse_linking_bytes_for(&text, None, false, false)
        .unwrap()
        .sections
        .unwrap()
}
fn fails(sections: &bald_script_sections::Sections, facts: Vec<Defined>) -> bool {
    bald_script_early::check(sections, false, &|a| !a.provide, Some(&View(facts))).is_err()
}
#[test]
fn input_before_script_is_visible_and_later_input_is_not() {
    for body in [false, true] {
        for name in [b"input".as_slice(), b"\xffinput"] {
            let sections = sections(name, body);
            for before in [false, true] {
                let records = vec![(b"chosen".to_vec(), usize::from(before), false)];
                let facts = observe_definitions(&sections, &records, &|query, boundary| {
                    query == name && 0 < boundary
                });
                assert_eq!(facts.len(), 1);
                assert_eq!(facts[0].value, before);
                assert_eq!(fails(&sections, facts), !before);
            }
        }
    }
}
#[test]
fn same_input_position_preserves_defsym_before_and_after_ties() {
    for body in [false, true] {
        let sections = sections(b"option", body);
        let option = (b"option".to_vec(), 0, false);
        let chosen = (b"chosen".to_vec(), 0, false);
        for before in [false, true] {
            let records = if before {
                vec![option.clone(), chosen.clone()]
            } else {
                vec![chosen.clone(), option.clone()]
            };
            let facts = observe_definitions(&sections, &records, &|_, _| false);
            assert_eq!(facts[0].value, before);
            assert_eq!(fails(&sections, facts), !before);
        }
    }
}
#[test]
fn fresh_link_observations_do_not_persist_symbol_edits_in_shared_sections() {
    let sections = sections(b"input", false);
    let records = vec![(b"chosen".to_vec(), 1, false)];
    for present in [true, false, true] {
        let facts = observe_definitions(&sections, &records, &|_, _| present);
        assert_eq!(facts[0].value, present);
        assert_eq!(fails(&sections, facts), !present);
    }
}
#[test]
fn retained_dso_position_cannot_be_revived_by_a_later_regular_provider() {
    for body in [false, true] {
        for name in [b"input".as_slice(), b"\xffinput"] {
            let sections = sections(name, body);
            let records = vec![(b"chosen".to_vec(), 1, false)];
            for regular_before in [false, true] {
                let facts = observe_definitions(&sections, &records, &|_, _| regular_before);
                // An inactive earlier DSO contributes no retained position, even
                // when the final object-symbol map contains this same name.
                assert!(bald_script_early::with_dso_definitions(Some(&facts), &[]).is_none());
                assert_eq!(fails(&sections, facts.clone()), !regular_before);
                for position in [0, 1, 2] {
                    let retained = vec![(name.to_vec(), position)];
                    let completed =
                        bald_script_early::with_dso_definitions(Some(&facts), &retained);
                    let visible = regular_before || position < 1;
                    assert_eq!(completed.is_some(), !regular_before && position < 1);
                    assert_eq!(
                        fails(&sections, completed.unwrap_or_else(|| facts.clone())),
                        !visible
                    );
                }
                // Reusing the parsed script after discarding/restoring a DSO
                // cannot alter the original per-link observations.
                assert_eq!(facts[0].value, regular_before);
            }
        }
    }
}

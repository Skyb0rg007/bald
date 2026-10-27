use bald_script_parse::parse_with;

#[test]
fn shared_include_state_preserves_user_definitions_before_and_after_generated_names() {
    let group =
        b"SECTIONS { OVERLAY 0x500000 : AT(0x800000) { .one.a { BYTE(1) } .onea { BYTE(2) } } }";
    for user_first in [false, true] {
        let loader = |_: &std::path::Path| Ok(group.to_vec());
        let user = "PROVIDE_HIDDEN(__load_start_onea = 99);";
        let text = if user_first {
            format!("{user} INCLUDE group.ld")
        } else {
            format!("INCLUDE group.ld {user}")
        };
        let sections = parse_with(&text, Some(&loader)).unwrap().sections.unwrap();
        for script in [&sections, &sections.clone()] {
            let choices: Vec<_> = script
                .effective_assignments()
                .filter(|a| a.name == "__load_start_onea")
                .collect();
            assert_eq!(choices.len(), 1);
            assert!(!choices[0].overlay_boundary);
            assert!(choices[0].provide && choices[0].hidden);
        }
    }
}

#[test]
fn completed_parser_seeds_first_symbol_iteration_without_lookahead() {
    use bald_script_sections::Command;
    use std::cell::Cell;
    let sections = bald_script_parse::parse("SECTIONS { OVERLAY 0x500000 : AT(0x800000) { .one { BYTE(1) } .two { BYTE(2) } } } ordinary = 3;").unwrap().sections.unwrap();
    let visits = Cell::new(0);
    let assignments = sections
        .commands()
        .iter()
        .filter_map(|command| match command {
            Command::Assign(assignment) => Some(assignment),
            Command::Output(_) | Command::Discard(_) | Command::Assert(..) => None,
        })
        .inspect(|_| visits.set(visits.get() + 1));
    let count = assignments.clone().count();
    visits.set(0);
    assert_eq!(sections.commands().effective(assignments).count(), count);
    assert_eq!(visits.get(), count);
}

#[test]
fn pruned_special_body_cannot_suppress_a_surviving_generated_boundary() {
    let text = "SECTIONS { OVERLAY 0x500000 : AT(0x800000) { .one { BYTE(1) } } .victim : SPECIAL { BYTE(2) } .victim : SPECIAL { PROVIDE(__load_start_one = 99); BYTE(3) } }";
    let sections = bald_script_parse::parse(text).unwrap().sections.unwrap();
    assert_eq!(
        sections.names().filter(|name| *name == b".victim").count(),
        1
    );
    let choices: Vec<_> = sections
        .effective_assignments()
        .filter(|assignment| assignment.name == "__load_start_one")
        .collect();
    assert_eq!(choices.len(), 1);
    assert!(choices[0].overlay_boundary);
}

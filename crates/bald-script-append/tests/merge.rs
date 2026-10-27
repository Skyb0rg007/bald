use bald_script_append::append;
use bald_script_parse::parse;
use bald_script_sections::{Command, Place, SecCommand};

#[test]
fn explicit_script_precedes_positional_commands_and_ids_remain_unique() {
    let before = parse("MEMORY { first : ORIGIN = 0x400000, LENGTH = 0x1000 } SECTIONS { a = 1; .main : { KEEP(*(.text)) LONG(1) b = .; } >first }").unwrap().sections.unwrap();
    let after = parse("MEMORY { second : ORIGIN = 0x800000, LENGTH = 0x1000 } SECTIONS { c = 2; .later : AT(0x900000) { *(.text .unusual) LONG(2) d = .; } >second }").unwrap().sections.unwrap();
    let merged = append(before, after);
    assert!(matches!(
        merged.place("e.o", b".text", 6),
        Some(Place::Into {
            name: b".main",
            keep: true,
            ..
        })
    ));
    assert!(matches!(
        merged.place("e.o", b".unusual", 6),
        Some(Place::Into {
            name: b".later",
            ..
        })
    ));
    assert_eq!(merged.regions().len(), 2);
    assert!(merged.output(b".later").unwrap().at.is_some());
    let mut assignments = Vec::new();
    let mut data = Vec::new();
    for command in merged.commands().iter() {
        match command {
            Command::Assign(assign) => assignments.push(assign.id),
            Command::Output(output) => {
                for item in &output.body {
                    match item {
                        SecCommand::Assign(assign) => assignments.push(assign.id),
                        SecCommand::Data(value) => data.push(value.id),
                        SecCommand::Input(_) | SecCommand::Fill(_) => {}
                    }
                }
            }
            Command::Discard(_) | Command::Assert(..) => {}
        }
    }
    assignments.sort();
    assignments.dedup();
    data.sort();
    data.dedup();
    assert_eq!(assignments.len(), 4);
    assert_eq!(data.len(), 2);
}

#[test]
fn renumbering_reseeds_collision_choices_and_explicit_fallbacks() {
    let group =
        "SECTIONS { OVERLAY 0x500000 : AT(0x800000) { .one.a { BYTE(1) } .onea { BYTE(2) } } }";
    for earlier_user in [false, true] {
        for later_user in [false, true] {
            let before = parse(&format!(
                "{}{}",
                if earlier_user {
                    "PROVIDE_HIDDEN(__load_start_onea = 99);"
                } else {
                    ""
                },
                group
            ))
            .unwrap()
            .sections
            .unwrap();
            let after = parse(&format!(
                "{}{}",
                group,
                if later_user {
                    "PROVIDE(__load_start_onea = 88);"
                } else {
                    ""
                }
            ))
            .unwrap()
            .sections
            .unwrap();
            let _ = before.effective_assignments().count();
            let _ = after.effective_assignments().count();
            let merged = append(before, after);
            let selected: Vec<_> = merged
                .effective_assignments()
                .filter(|a| a.name == "__load_start_onea")
                .collect();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].overlay_boundary, !earlier_user && !later_user);
            assert_eq!(selected[0].hidden, earlier_user);
        }
    }
}

#[test]
fn merged_parser_seed_avoids_cold_lookahead_after_id_renumbering() {
    use std::cell::Cell;
    let group =
        "SECTIONS { OVERLAY 0x500000 : AT(0x800000) { .one { BYTE(1) } .two { BYTE(2) } } }";
    let merged = append(
        parse(group).unwrap().sections.unwrap(),
        parse(group).unwrap().sections.unwrap(),
    );
    let visits = Cell::new(0);
    let assignments = merged
        .commands()
        .iter()
        .filter_map(|command| match command {
            Command::Assign(assignment) => Some(assignment),
            Command::Output(_) | Command::Discard(_) | Command::Assert(..) => None,
        })
        .inspect(|_| visits.set(visits.get() + 1));
    let count = assignments.clone().count();
    visits.set(0);
    assert!(merged.commands().effective(assignments).count() < count);
    assert_eq!(visits.get(), count);
}

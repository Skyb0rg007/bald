use bald_script_sections::{Command, OutputSection, Sections};

fn sections() -> Sections {
    Sections::from_parsed(
        vec![
            Command::Output(Box::new(OutputSection {
                name: ".constrained".into(),
                only_if_write: Some(true),
                ..Default::default()
            })),
            Command::Output(Box::new(OutputSection {
                name: ".ordinary".into(),
                ..Default::default()
            })),
        ],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    )
}

#[test]
fn argument_preparation_can_reorder_before_input_constraints() {
    let mut sections = sections();
    let mut reversed = sections.commands.to_vec();
    reversed.reverse();
    sections.replace_commands(reversed);
    sections.decide_constraints(&[]);
    assert!(!sections.dropped(0));
    assert!(sections.dropped(1));
    let Command::Output(constrained) = &sections.commands[1] else {
        panic!()
    };
    assert_eq!(constrained.name.as_bytes(), b".constrained");
}

#[test]
fn reordering_after_constraint_decisions_is_rejected_before_mutation() {
    let mut sections = sections();
    sections.decide_constraints(&[]);
    assert!(sections.dropped(0));
    assert!(!sections.dropped(1));
    let mut reversed = sections.commands.to_vec();
    reversed.reverse();
    let rejected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sections.replace_commands(reversed)
    }));
    assert!(rejected.is_err());
    assert!(sections.dropped(0));
    assert!(!sections.dropped(1));
    let Command::Output(constrained) = &sections.commands[0] else {
        panic!()
    };
    assert_eq!(constrained.name.as_bytes(), b".constrained");
}

use bald_script_sections::{Command, OutputSection, Place, SecCommand, Sections};

fn spec(rank: u32, file: &str, pattern: &str) -> bald_script_sections::InputSpec {
    bald_script_sections::InputSpec {
        rank: bald_script_sections::InputSpecId::from_u32(rank),
        file: bald_script_file_match::FilePattern::parse(file),
        exclude: vec![],
        sections: vec![bald_symbol_pattern::Pattern::parse(pattern)],
        common: false,
        keep: false,
        sort: Default::default(),
        pattern_sorts: vec![],
        file_sort: Default::default(),
        want_flags: 0,
        reject_flags: 0,
    }
}

/// Every query over derived state answers as a script built from scratch
/// with the same commands does.
fn assert_matches_fresh(sections: &Sections) {
    let fresh = Sections::from_parsed(sections.commands().to_vec(), vec![], vec![], vec![], vec![], vec![]);
    assert_eq!(sections.file_sensitive(), fresh.file_sensitive());
    assert_eq!(sections.has_deferred_types(), fresh.has_deferred_types());
    assert_eq!(sections.has_output_addresses(), fresh.has_output_addresses());
    for file in ["a.o", "crt0.o", "lib.a(m.o)"] {
        for section in [".text", ".text.hot", ".data", ".bss", ".rodata", ".late"] {
            for flags in [0, 1] {
                let section = section.as_bytes();
                assert_eq!(
                    sections.place(file, section, flags),
                    fresh.place(file, section, flags),
                    "{file} {section:?} {flags}"
                );
                assert_eq!(
                    sections.constrained_matches(file, section, flags),
                    fresh.constrained_matches(file, section, flags)
                );
            }
        }
    }
}

#[test]
fn every_command_edit_rebuilds_derived_queries() {
    let mut sections = sections();
    assert_matches_fresh(&sections);
    // New patterns (bloom and index), a constrained description, a file
    // selector (file sensitivity), an address and a deferred type.
    sections.edit_commands(|commands| {
        commands.push(Command::Output(Box::new(OutputSection {
            name: ".late".into(),
            only_if_write: Some(false),
            addr: Some(bald_script_expr::Expr::Num(0x1000)),
            type_expression: Some(Box::new(bald_script_expr::Expr::Num(1))),
            body: vec![SecCommand::Input(spec(0, "crt0.o", ".text*")), SecCommand::Input(spec(1, "*", ".late"))],
            ..Default::default()
        })));
        commands.insert(0, Command::Discard(vec![spec(2, "*", ".bss")].into()));
    });
    assert!(sections.file_sensitive() && sections.has_deferred_types());
    assert!(sections.has_output_addresses());
    assert!(matches!(sections.place("a.o", b".bss", 1), Some(Place::Discard)));
    assert!(sections.constrained_matches("crt0.o", b".text", 0).is_some());
    assert_matches_fresh(&sections);
    // Removing them again restores the original answers.
    sections.edit_commands(|commands| {
        commands.remove(0);
        commands.pop();
    });
    assert!(!sections.file_sensitive() && !sections.has_deferred_types());
    assert_eq!(sections.place("a.o", b".bss", 1), None);
    assert_matches_fresh(&sections);
    // An equal-position owner change: the same index, another description.
    sections.edit_commands(|commands| {
        commands[1] = Command::Output(Box::new(OutputSection {
            name: ".ordinary2".into(),
            body: vec![SecCommand::Input(spec(0, "*", ".data"))],
            ..Default::default()
        }));
    });
    assert!(matches!(sections.place("a.o", b".data", 1), Some(Place::Into { name: b".ordinary2", .. })));
    assert_matches_fresh(&sections);
}

#[test]
fn edits_after_constraint_decisions_are_rejected_before_mutation() {
    let mut sections = sections();
    sections.decide_constraints(&[]);
    let rejected =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sections.edit_commands(|commands| commands.clear())));
    assert!(rejected.is_err());
    assert_eq!(sections.commands().len(), 2);
    assert!(sections.dropped(0));
}

#[test]
#[expect(clippy::wildcard_enum_match_arm)]
fn resolving_types_is_valid_after_decisions_and_changes_no_derived_query() {
    let mut sections = Sections::from_parsed(
        vec![Command::Output(Box::new(OutputSection {
            name: ".typed".into(),
            type_expression: Some(Box::new(bald_script_expr::Expr::Num(7))),
            body: vec![SecCommand::Input(spec(0, "*", ".data"))],
            ..Default::default()
        }))],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    );
    sections.decide_constraints(&[]);
    sections
        .resolve_types(|expression| match expression {
            bald_script_expr::Expr::Num(value) => Ok::<_, ()>(*value as u32),
            _ => Err(()),
        })
        .unwrap();
    let Command::Output(output) = &sections.commands()[0] else { panic!() };
    assert_eq!(output.sh_type, Some(7));
    assert_matches_fresh(&sections);
}

fn sections() -> Sections {
    Sections::from_parsed(
        vec![
            Command::Output(Box::new(OutputSection {
                name: ".constrained".into(),
                only_if_write: Some(true),
                ..Default::default()
            })),
            Command::Output(Box::new(OutputSection { name: ".ordinary".into(), ..Default::default() })),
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
    let mut reversed = sections.commands().to_vec();
    reversed.reverse();
    sections.replace_commands(reversed);
    sections.decide_constraints(&[]);
    assert!(!sections.dropped(0));
    assert!(sections.dropped(1));
    let Command::Output(constrained) = &sections.commands()[1] else { panic!() };
    assert_eq!(constrained.name.as_bytes(), b".constrained");
}

#[test]
fn reordering_after_constraint_decisions_is_rejected_before_mutation() {
    let mut sections = sections();
    sections.decide_constraints(&[]);
    assert!(sections.dropped(0));
    assert!(!sections.dropped(1));
    let mut reversed = sections.commands().to_vec();
    reversed.reverse();
    let rejected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sections.replace_commands(reversed)));
    assert!(rejected.is_err());
    assert!(sections.dropped(0));
    assert!(!sections.dropped(1));
    let Command::Output(constrained) = &sections.commands()[0] else { panic!() };
    assert_eq!(constrained.name.as_bytes(), b".constrained");
}

#[test]
fn lld_insert_discards_linker_generated_inputs() {
    let mut script = Sections::from_parsed(
        vec![Command::Discard(vec![spec(0, "*", ".eh_frame*")].into())],
        vec![],
        vec![bald_script_decls::Insert { start: 0, end: 1, after: true, section: ".text".into() }],
        vec![],
        vec![],
        vec![],
    );
    script.lld = true;
    for name in [b".eh_frame".as_slice(), b".eh_frame_hdr"] {
        assert_eq!(script.claim_linker_made(name), Some(Place::Discard));
    }
    assert_eq!(script.claim_linker_made(b".got"), None);
}

#[test]
fn output_lookup_tracks_reordering_renaming_and_duplicate_descriptions() {
    let output = |name: &str, kind| {
        Command::Output(Box::new(OutputSection { name: name.into(), sh_type: Some(kind), ..Default::default() }))
    };
    let mut sections = Sections::from_parsed(
        vec![output(".same", 1), output(".same", 2), output(".other", 3)],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
    );
    assert_eq!(sections.output(b".same").unwrap().sh_type, Some(1));
    sections.edit_commands(|commands| commands.reverse());
    assert_eq!(sections.output(b".same").unwrap().sh_type, Some(2));
    sections.edit_commands(|commands| commands[1] = output(".renamed", 4));
    assert_eq!(sections.output(b".same").unwrap().sh_type, Some(1));
    assert_eq!(sections.output(b".renamed").unwrap().sh_type, Some(4));
    sections.replace_commands(vec![]);
    assert!(sections.output(b".same").is_none());
    assert!(sections.output(b".renamed").is_none());
}

#[test]
fn output_lookup_skips_only_dropped_duplicates() {
    let outputs = [Some(true), Some(false), None]
        .into_iter()
        .enumerate()
        .map(|(i, constraint)| {
            Command::Output(Box::new(OutputSection {
                name: ".same".into(),
                sh_type: Some(i as u32 + 1),
                only_if_write: constraint,
                ..Default::default()
            }))
        })
        .collect();
    let sections = Sections::from_parsed(outputs, vec![], vec![], vec![], vec![], vec![]);
    assert_eq!(sections.output(b".same").unwrap().sh_type, Some(1));
    sections.decide_constraints(&[]);
    assert_eq!(sections.output(b".same").unwrap().sh_type, Some(2));
    assert_eq!(sections.clone().output(b".same").unwrap().sh_type, Some(2));
}

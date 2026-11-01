use bald_script_assignments::commands::Commands;
use bald_script_expr::{Assign, AssignId, Expr};
use std::cell::Cell;

fn assignment(id: u32, generated: bool) -> Assign {
    Assign {
        wrapped_name: None,
        id: AssignId::from_u32(id),
        name: "__load_start_a".into(),
        expr: Expr::Num(u64::from(id)),
        provide: true,
        overlay_boundary: generated,
        hidden: false,
    }
}

fn selected(commands: &Commands<Assign>) -> Vec<AssignId> {
    commands.effective(commands.iter()).map(|a| a.id).collect()
}

#[test]
fn repeated_reads_and_clones_reuse_selection_without_lookahead_scans() {
    let commands: Commands<_> = vec![assignment(0, true), assignment(1, true)].into();
    assert_eq!(selected(&commands), [AssignId::from_u32(1)]);
    for commands in [&commands, &commands.clone()] {
        let visits = Cell::new(0);
        let assignments = commands.iter().inspect(|_| visits.set(visits.get() + 1));
        let ids: Vec<_> = commands.effective(assignments).map(|a| a.id).collect();
        assert_eq!(ids, [AssignId::from_u32(1)]);
        assert_eq!(
            visits.get(),
            2,
            "cached reads visit the assignment stream once"
        );
    }
}

#[test]
fn direct_edits_and_mutable_iteration_invalidate_only_the_mutated_clone() {
    let original: Commands<_> = vec![assignment(0, true), assignment(1, true)].into();
    assert_eq!(selected(&original), [AssignId::from_u32(1)]);
    let mut changed = original.clone();
    changed[0].overlay_boundary = false;
    assert_eq!(selected(&changed), [AssignId::from_u32(0)]);
    assert_eq!(selected(&original), [AssignId::from_u32(1)]);
    for assignment in &mut changed {
        assignment.overlay_boundary = true;
    }
    assert_eq!(selected(&changed), [AssignId::from_u32(1)]);
    changed.iter_mut().last().unwrap().name = "other".into();
    assert_eq!(selected(&changed), [0, 1].map(AssignId::from_u32));
}

#[test]
fn append_take_and_renumber_do_not_reuse_a_stale_selection() {
    let mut commands: Commands<_> = vec![assignment(0, true)].into();
    assert_eq!(selected(&commands), [AssignId::from_u32(0)]);
    let mut after: Commands<_> = vec![assignment(1, true)].into();
    assert_eq!(selected(&after), [AssignId::from_u32(1)]);
    commands.append(&mut after);
    assert_eq!(selected(&commands), [AssignId::from_u32(1)]);
    commands.reverse();
    for (id, assignment) in commands.iter_mut().enumerate() {
        assignment.id = AssignId::from_u32(u32::try_from(id).unwrap());
    }
    assert_eq!(selected(&commands), [AssignId::from_u32(1)]);
    let mut commands = std::mem::take(&mut commands);
    commands.push(assignment(2, false));
    assert_eq!(selected(&commands), [AssignId::from_u32(2)]);
}

#[test]
fn ordinary_streams_do_not_initialize_or_scan_the_cache() {
    let commands: Commands<_> = vec![assignment(0, false), assignment(1, false)].into();
    let visits = Cell::new(0);
    let assignments = commands.iter().inspect(|_| visits.set(visits.get() + 1));
    assert_eq!(commands.effective(assignments).count(), 1);
    assert_eq!(
        visits.get(),
        4,
        "ordinary PROVIDE keeps its existing preceding scan"
    );
}

#[test]
fn parser_seed_avoids_even_the_first_cold_lookahead() {
    let mut parsed = bald_script_assignments::parsed::Parsed::default();
    let mut commands: Commands<_> = vec![assignment(0, true), assignment(1, true)].into();
    for assignment in &commands {
        parsed.observe(assignment);
    }
    commands.seed(parsed);
    let visits = Cell::new(0);
    let assignments = commands.iter().inspect(|_| visits.set(visits.get() + 1));
    assert_eq!(commands.effective(assignments).count(), 1);
    assert_eq!(
        visits.get(),
        2,
        "parser seed must avoid the initial AST rebuild"
    );
    commands[0].overlay_boundary = false;
    assert_eq!(selected(&commands), [AssignId::from_u32(0)]);
}

#[test]
fn seeds_preserve_all_explicit_positions_and_unrecognized_mutated_names() {
    for user in 0..=3 {
        for hidden in [false, true] {
            let mut entries = vec![
                assignment(0, true),
                assignment(1, true),
                assignment(2, true),
            ];
            let mut explicit = assignment(3, false);
            explicit.hidden = hidden;
            entries.insert(user, explicit);
            let mut parsed = bald_script_assignments::parsed::Parsed::default();
            for assignment in &entries {
                parsed.observe(assignment);
            }
            let expected: Vec<_> = bald_script_assignments::effective(entries.iter())
                .map(|a| a.id)
                .collect();
            let mut commands: Commands<_> = entries.into();
            commands.seed(parsed);
            assert_eq!(selected(&commands), expected);
        }
    }
    let mut entries = vec![assignment(0, true), assignment(1, true)];
    entries[1].name = "arbitrary-marked-name".into();
    let mut parsed = bald_script_assignments::parsed::Parsed::default();
    for assignment in &entries {
        parsed.observe(assignment);
    }
    let mut commands: Commands<_> = entries.into();
    commands.seed(parsed);
    assert_eq!(selected(&commands), [0, 1].map(AssignId::from_u32));
}

use bald_script_assignments::effective;
use bald_script_expr::{Assign, AssignId, Expr};

fn entry(id: u32, overlay_boundary: bool, provide: bool) -> Assign {
    Assign {
        wrapped_name: None,
        id: AssignId::from_u32(id),
        name: "boundary".into(),
        expr: Expr::Num(u64::from(id)),
        provide,
        overlay_boundary,
        hidden: false,
    }
}

#[test]
fn generated_collisions_choose_last_but_explicit_provides_always_win() {
    for entries in [
        vec![entry(0, true, true), entry(1, true, true)],
        vec![
            entry(0, true, true),
            entry(1, false, true),
            entry(2, true, true),
        ],
        vec![
            entry(0, false, true),
            entry(1, true, true),
            entry(2, true, true),
        ],
        vec![
            entry(0, true, true),
            entry(1, true, true),
            entry(2, false, true),
        ],
    ] {
        let want = if entries.iter().any(|a| !a.overlay_boundary) {
            entries.iter().find(|a| !a.overlay_boundary).unwrap().id
        } else {
            entries.last().unwrap().id
        };
        assert_eq!(
            effective(entries.iter()).map(|a| a.id).collect::<Vec<_>>(),
            [want]
        );
    }
}

#[test]
fn appended_script_streams_preserve_user_and_generated_identity() {
    let first = [entry(0, true, true)];
    let second = [entry(1, true, true)];
    assert_eq!(
        effective(first.iter().chain(second.iter()))
            .map(|a| a.id)
            .collect::<Vec<_>>(),
        [AssignId::from_u32(1)]
    );
    let explicit = [entry(2, false, true), entry(3, false, true)];
    assert_eq!(
        effective(first.iter().chain(second.iter()).chain(explicit.iter()))
            .map(|a| a.id)
            .collect::<Vec<_>>(),
        [AssignId::from_u32(2)]
    );
}

#[test]
fn ordinary_assignments_keep_existing_semantics() {
    let entries = [
        entry(0, false, false),
        entry(1, false, true),
        entry(2, false, false),
    ];
    assert_eq!(
        effective(entries.iter()).map(|a| a.id).collect::<Vec<_>>(),
        [AssignId::from_u32(0), AssignId::from_u32(2)]
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn assignment_layout_remains_compact() {
    assert_eq!(std::mem::size_of::<Assign>(), 80);
    assert_eq!(std::mem::align_of::<Assign>(), 8);
}

fn named(id: u32, name: &str, generated: bool, provide: bool) -> Assign {
    Assign {
        name: name.into(),
        ..entry(id, generated, provide)
    }
}

#[test]
fn unrelated_generated_names_do_not_require_a_fixed_prefix() {
    let entries = [
        named(0, "left", true, true),
        named(1, "right", true, true),
        named(2, "left", true, true),
        named(3, "left", false, true),
        named(4, "ordinary", false, false),
    ];
    assert_eq!(
        effective(entries.iter()).map(|a| a.id).collect::<Vec<_>>(),
        [1, 3, 4].map(AssignId::from_u32)
    );
}

#[test]
fn explicit_definition_after_many_unrelated_names_keeps_precedence() {
    let mut entries = vec![
        named(0, "__load_start_a", true, true),
        named(1, "__load_stop_b", true, true),
    ];
    entries.extend((2..10_002).map(|id| named(id, &format!("ordinary_{id}"), false, false)));
    entries.push(named(10_002, "__load_star", false, true));
    entries.push(named(10_003, "__load_start_a", false, true));
    let selected: Vec<_> = effective(entries.iter()).map(|a| a.id).collect();
    assert_eq!(selected.len(), 10_003);
    assert_eq!(selected.first(), Some(&AssignId::from_u32(1)));
    assert_eq!(selected.last(), Some(&AssignId::from_u32(10_003)));
}

use bald_script_assignments::effective;
use bald_script_expr::{Assign, AssignId, Expr};

fn entry(id: u32, overlay_boundary: bool, provide: bool) -> Assign {
    Assign {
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
fn provenance_uses_existing_assignment_padding() {
    assert_eq!(std::mem::size_of::<Assign>(), 72);
    assert_eq!(std::mem::align_of::<Assign>(), 8);
}

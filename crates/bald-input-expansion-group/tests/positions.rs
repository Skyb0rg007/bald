use bald_input_expansion_group::deduplicate;
use bald_input_script::ImplicitScript;
use bald_input_types::{MemberUnit, RawInput};
use bald_script_expr::AssignId;

fn member<'a>(name: &'a str, data: &'a [u8]) -> MemberUnit<'a> {
    MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name,
        archive_name_len: 5,
        rank: 2,
        read_until: 2.into(),
        data,
        syms: &[],
        meta: &[],
    }
}

#[test]
fn dedup_remaps_unsorted_argv_and_nested_opening_boundaries() {
    let bytes = [1, 2, 3];
    let other_bytes = [4, 5, 6];
    let first = member("lib.a(a.o)", &bytes);
    let repeated = member("lib.a(a.o)", &bytes);
    let other = member("lib.a(b.o)", &other_bytes);
    let mut units = vec![
        RawInput::Member(&first),
        RawInput::Member(&repeated),
        RawInput::Member(&other),
    ];
    let mut positions = vec![2, 0, 3];
    let mut scripts = vec![
        ImplicitScript {
            load_position: 1,
            group_end: Some(3),
            provide_positions: vec![(AssignId::from_u32(0), 2)],
            ..Default::default()
        },
        ImplicitScript {
            load_position: 2,
            provide_positions: vec![(AssignId::from_u32(1), 0)],
            ..Default::default()
        },
    ];
    assert_eq!(
        deduplicate(false, &mut units, 256 << 20, &mut positions, &mut scripts),
        3
    );
    assert_eq!(positions, [1, 0, 2]);
    assert_eq!(
        scripts
            .iter()
            .map(|script| script.load_position)
            .collect::<Vec<_>>(),
        [1, 1]
    );
    assert_eq!(units.len(), 2);
    assert_eq!(scripts[0].group_end, Some(2));
    assert_eq!(scripts[0].provide_positions[0].1, 1);
    assert_eq!(scripts[1].provide_positions[0].1, 0);
}

#[test]
fn an_empty_deferred_script_does_not_extend_group_through_outside_objects() {
    use bald_args_common::{Input, InputKind};
    use bald_input_expansion_group::RawGroup;
    use bald_input_expansion_group::opening::GroupEnds;
    let input = |group| Input {
        kind: InputKind::File("fixture".into()),
        group,
        direct: true,
        script_applied: false,
        as_needed: false,
        copy_needed: false,
        whole_archive: false,
        weak: false,
        lazy: false,
        binary: false,
        link_static: false,
    };
    let inputs = [input(7), input(7), input(0)];
    let mut scripts = vec![ImplicitScript {
        position: 0,
        load_position: 2,
        provide_positions: vec![(AssignId::from_u32(0), 0)],
        ..Default::default()
    }];
    let groups = vec![Ok(RawGroup::Script(Vec::new(), 0, scripts, 0))];
    let mut ends = GroupEnds::new(&inputs, &groups);
    ends.before(7, 0);
    ends.after(7, 0, 1);
    ends.after(0, 1, 2);
    ends.after(7, 2, 2);
    let RawGroup::Script(_, _, restored, _) = groups.into_iter().next().unwrap().unwrap() else {
        unreachable!()
    };
    scripts = restored;
    ends.assign(&inputs, &mut scripts);
    assert_eq!(scripts[0].group_end, Some(1));
}

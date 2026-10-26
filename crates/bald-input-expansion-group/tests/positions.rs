use bald_input_expansion_group::deduplicate;
use bald_input_script::ImplicitScript;
use bald_input_types::{MemberUnit, RawInput};

fn member<'a>(name: &'a str, data: &'a [u8]) -> MemberUnit<'a> {
    MemberUnit {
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
            ..Default::default()
        },
        ImplicitScript {
            load_position: 2,
            ..Default::default()
        },
    ];
    assert_eq!(
        deduplicate(&mut units, 256 << 20, &mut positions, &mut scripts),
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
}

use bald_layout_script_input_order::compare_contributions;
use bald_script_sort_kind::{FileSort, SectionOrder, SortKind};

fn sorted(outer: SectionOrder, inner: Option<SectionOrder>) -> Vec<&'static [u8]> {
    let mut inputs = vec![
        (b".b".as_slice(), 16, 0),
        (b".a".as_slice(), 1, 1),
        (b".c".as_slice(), 4, 2),
    ];
    inputs.sort_by(|a, b| {
        compare_contributions(
            None,
            FileSort::None,
            false,
            SortKind::Lld { outer, inner },
            (None, a.0, a.1, (0, a.2)),
            (None, b.0, b.1, (0, b.2)),
        )
    });
    inputs.into_iter().map(|input| input.0).collect()
}

#[test]
fn reverse_uses_encounter_order_and_outer_precedence() {
    assert_eq!(sorted(SectionOrder::Reverse, None), [b".c", b".a", b".b"]);
    assert_eq!(
        sorted(SectionOrder::Name, Some(SectionOrder::Reverse)),
        [b".a", b".b", b".c"]
    );
    assert_eq!(
        sorted(SectionOrder::Reverse, Some(SectionOrder::Name)),
        [b".c", b".b", b".a"]
    );
    assert_eq!(
        sorted(SectionOrder::Reverse, Some(SectionOrder::Alignment)),
        [b".a", b".c", b".b"]
    );
    assert_eq!(
        sorted(SectionOrder::None, Some(SectionOrder::Name)),
        [b".b", b".a", b".c"]
    );
    assert_eq!(
        sorted(SectionOrder::Reverse, Some(SectionOrder::Reverse)),
        [b".b", b".a", b".c"]
    );
}

#[test]
fn lld_priority_retains_zero_large_suffixes_and_ctor_inversion() {
    let mut inputs = vec![
        (b".other".as_slice(), 0),
        (b".init_array.70000".as_slice(), 1),
        (b".init_array.0".as_slice(), 2),
        (b".ctors.65534".as_slice(), 3),
        (b".init_array.1".as_slice(), 4),
    ];
    inputs.sort_by(|a, b| {
        compare_contributions(
            None,
            FileSort::None,
            false,
            SortKind::Lld {
                outer: SectionOrder::Priority,
                inner: None,
            },
            (None, a.0, 1, (0, a.1)),
            (None, b.0, 1, (0, b.1)),
        )
    });
    let names: Vec<_> = inputs.into_iter().map(|entry| entry.0).collect();
    assert_eq!(
        names,
        [
            b".init_array.0".as_slice(),
            b".ctors.65534",
            b".init_array.1",
            b".other",
            b".init_array.70000"
        ]
    );
}

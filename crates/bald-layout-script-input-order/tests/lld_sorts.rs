use bald_layout_script_input_order::compare_contributions;
use bald_script_sections::{FileSort, SectionOrder, SortKind};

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

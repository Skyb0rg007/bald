use bald_script_sort_kind::{SectionOrder, SortKind};
use bald_script_sort_policy::{section, summary, with_command_line};

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|word| word.to_string()).collect()
}

#[test]
fn nested_frontend_grammar() {
    for first in ["SORT_BY_NAME", "SORT_BY_ALIGNMENT"] {
        for second in ["SORT_BY_NAME", "SORT_BY_ALIGNMENT"] {
            assert!(section(&words(&[first, second, "REVERSE"]), false).is_ok());
        }
    }
    for inner in ["SORT_BY_NAME", "SORT_NONE", "SORT_BY_ALIGNMENT", "REVERSE"] {
        assert!(section(&words(&["SORT_NONE", inner]), true).is_ok());
        assert_eq!(
            section(&words(&["SORT_NONE", inner]), false).is_ok(),
            inner == "REVERSE"
        );
    }
    assert_eq!(
        section(&words(&["REVERSE", "SORT_BY_NAME"]), true).unwrap(),
        SortKind::Lld {
            outer: SectionOrder::Reverse,
            inner: Some(SectionOrder::Name)
        }
    );
}

#[test]
fn command_line_sorts_never_touch_sort_none_patterns() {
    for by_alignment in [false, true] {
        for kind in [SortKind::None, SortKind::ByName, SortKind::ByAlignment] {
            assert_eq!(with_command_line(kind, true, by_alignment), kind);
        }
    }
    assert_eq!(
        with_command_line(SortKind::None, false, true),
        SortKind::ByAlignment
    );
    assert_eq!(
        with_command_line(SortKind::ByAlignmentWithReverse, false, false),
        SortKind::ByAlignmentThenNameReverse
    );
    let lld = SortKind::Lld {
        outer: SectionOrder::Reverse,
        inner: None,
    };
    assert_eq!(
        with_command_line(lld, false, false),
        SortKind::Lld {
            outer: SectionOrder::Reverse,
            inner: Some(SectionOrder::Name)
        }
    );
}

#[test]
fn the_summary_is_the_first_sorted_pattern() {
    assert_eq!(summary(&[]), SortKind::None);
    assert_eq!(
        summary(&[
            (SortKind::None, true),
            (SortKind::ByAlignment, false),
            (SortKind::ByName, false)
        ]),
        SortKind::ByAlignment
    );
}

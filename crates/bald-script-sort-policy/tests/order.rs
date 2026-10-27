use bald_script_sort_kind::{SectionOrder, SortKind};
use bald_script_sort_policy::{compare, section, tie};

fn kind(words: &[&str], lld: bool) -> SortKind {
    section(
        &words
            .iter()
            .map(|word| word.to_string())
            .collect::<Vec<_>>(),
        lld,
    )
    .unwrap()
}

// Exercise the legacy packed comparator with the normalized frontend policy;
// actual layout comparators are covered by bald-layout-script-input-order tests.
fn packed(kind: SortKind) -> u8 {
    match kind {
        SortKind::Composed(code) => code,
        SortKind::Lld { outer, inner } => {
            let code = |order| match order {
                SectionOrder::None => 1,
                SectionOrder::Name => 2,
                SectionOrder::Alignment => 3,
                SectionOrder::Priority => 4,
                SectionOrder::Reverse => 5,
            };
            code(outer) | (inner.map_or(0, code) << 3)
        }
        other => panic!("expected frontend operation: {other:?}"),
    }
}

#[test]
fn nested_frontend_grammar_and_reverse_precedence() {
    for first in ["SORT_BY_NAME", "SORT_BY_ALIGNMENT"] {
        for second in ["SORT_BY_NAME", "SORT_BY_ALIGNMENT"] {
            assert!(section(&[first.into(), second.into(), "REVERSE".into()], false).is_ok());
        }
    }
    for inner in ["SORT_BY_NAME", "SORT_NONE", "SORT_BY_ALIGNMENT", "REVERSE"] {
        assert!(section(&["SORT_NONE".into(), inner.into()], true).is_ok());
        assert_eq!(
            section(&["SORT_NONE".into(), inner.into()], false).is_ok(),
            inner == "REVERSE"
        );
    }
    let input = [
        (b".data.b".as_slice(), 16, 2),
        (b".data.a".as_slice(), 1, 1),
        (b".data.c".as_slice(), 4, 3),
    ];
    for (words, expected) in [
        (vec!["REVERSE"], vec![3, 1, 2]),
        (vec!["SORT_BY_NAME", "REVERSE"], vec![1, 2, 3]),
        (vec!["REVERSE", "SORT_BY_NAME"], vec![3, 2, 1]),
        (vec!["REVERSE", "SORT_BY_ALIGNMENT"], vec![1, 3, 2]),
    ] {
        let policy = kind(&words, true);
        let code = packed(policy);
        let mut indices = [0, 1, 2];
        indices.sort_by(|&a, &b| {
            compare(code, (input[a].0, input[a].1), (input[b].0, input[b].1))
                .then_with(|| tie(policy, a.cmp(&b)))
        });
        assert_eq!(
            indices
                .iter()
                .map(|&index| input[index].2)
                .collect::<Vec<_>>(),
            expected
        );
    }
}

#[test]
fn lld_priority_ties_preserve_encounter_order_and_ctor_priorities_invert() {
    let code = packed(kind(&["SORT_BY_INIT_PRIORITY"], true));
    assert!(compare(code, (b".ctors.65530", 1), (b".ctors.65525", 1)).is_lt());
    assert!(compare(code, (b".init_array", 1), (b".init_array.65536", 1)).is_eq());
    assert!(compare(code, (b".data.zz", 1), (b".data.aa", 1)).is_eq());
}

// Exercise policy without LLVM so winner and visibility rules stay reviewable.
use bald_llvm_lto_policy::{native, resolution};
use bald_lto_request::decode::{DecodedModule, Symbols};
use native::{File, Group, Symbol, plan};
use std::collections::BTreeMap;

fn symbol(name: &'static [u8], flags: u32, size: u64, comdat: i64) -> Symbol<'static> {
    Symbol { name: name.into(), flags, common_size: size, comdat }
}
fn group(name: &'static [u8], flags: u32) -> Group<'static> {
    Group { name: name.into(), flags }
}
fn module(symbols: Symbols<'static>) -> [DecodedModule<'static>; 1] {
    [DecodedModule { identifier: b"input", symbols }]
}
fn file(symbols: Vec<Symbol<'static>>) -> File<'static> {
    File { groups: vec![], symbols }
}
fn resolutions(
    files: &[File<'_>],
    probe: bool,
    native: &[&[u8]],
    visible: &[&[u8]],
    interposable: &[&[u8]],
) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut result = vec![vec![]; files.len()];
    plan(if probe { 2 } else { 1 }, files, native, visible, interposable, false, |kind, module, bytes| {
        assert_eq!(kind, 2);
        result[module] = bytes.to_vec();
    })?;
    Ok(result)
}
#[test]
fn strong_weak_common_and_undefined_winners() {
    let files = [
        file(vec![symbol(b"strong", 2, 0, -1), symbol(b"common", 4, 4, -1), symbol(b"missing", 1, 0, -1)]),
        file(vec![symbol(b"strong", 0, 0, -1), symbol(b"common", 4, 8, -1)]),
    ];
    assert_eq!(resolutions(&files, false, &[], &[], &[]).unwrap(), [vec![4, 4, 0], vec![5, 5]]);
    let duplicate = [file(vec![symbol(b"x", 0, 0, -1)]), file(vec![symbol(b"x", 0, 0, -1)])];
    assert!(
        resolutions(&duplicate, false, &[], &[], &[]).unwrap_err().to_string().contains("duplicate LLVM symbol: x")
    );
}
#[test]
fn force_multiple_warns_and_keeps_the_first_strong_definition() {
    let files =
        [file(vec![symbol(b"x", 0, 0, -1)]), file(vec![symbol(b"x", 0, 0, -1)]), file(vec![symbol(b"x", 0, 0, -1)])];
    for mode in [1, 2] {
        let mut events = Vec::new();
        plan(mode, &files, &[], &[], &[], true, |kind, module, bytes| {
            events.push((kind, module, bytes.to_vec()));
        })
        .unwrap();
        let (winner, loser) = if mode == 1 { (5, 4) } else { (11, 10) };
        assert_eq!(
            events,
            vec![
                (3, 1, b"x".to_vec()),
                (3, 2, b"x".to_vec()),
                (2, 0, vec![winner]),
                (2, 1, vec![loser]),
                (2, 2, vec![loser]),
            ]
        );
        assert!(plan(mode, &files, &[], &[], &[], false, |_, _, _| {}).is_err());
    }
}
#[test]
fn visibility_interposition_and_probes() {
    let files = [file(vec![
        symbol(b"native", 0, 0, -1),
        symbol(b"export", 0, 0, -1),
        symbol(b"dynamic", 0, 0, -1),
        symbol(b"used", 8, 0, -1),
    ])];
    assert_eq!(resolutions(&files, false, &[b"native"], &[b"export"], &[b"dynamic"]).unwrap(), [vec![3, 7, 1, 7]]);
    assert_eq!(resolutions(&files, true, &[], &[], &[]).unwrap(), [vec![11; 4]]);
}
#[test]
fn dependent_groups_are_probed_and_any_groups_keep_first() {
    let make = || File { groups: vec![group(b"any", 0), group(b"largest", 1), group(b"native", 0)], symbols: vec![] };
    let mut events = vec![];
    plan(0, &[make(), make()], &[b"native"], &[], &[], false, |kind, module, bytes| {
        events.push((kind, module, bytes.to_vec()))
    })
    .unwrap();
    assert_eq!(events, vec![(0, 0, b"largest".to_vec()), (0, 0, b"native".to_vec()), (1, 1, b"any".to_vec())]);
}
#[test]
fn rejected_groups_and_unrelated_native_associates() {
    let make = |flags| File {
        groups: vec![group(b"leader", flags)],
        symbols: vec![symbol(b"leader", 0, 0, 0), symbol(b"associate", 0, 0, 0)],
    };
    let files = [make(2), make(0)];
    assert_eq!(resolutions(&files, false, &[b"leader"], &[], &[]).unwrap(), [vec![6, 4], vec![7, 5]]);
    assert_eq!(resolutions(&files, false, &[b"associate"], &[], &[]).unwrap(), [vec![4, 2], vec![5, 3]]);
}

#[test]
fn named_resolutions_follow_llvm_order_and_clear_undefined_prevailing() {
    let modules = module(Symbols::Named(BTreeMap::from([(b"first".as_slice(), 7), (b"second".as_slice(), 31)])));
    let files = [file(vec![symbol(b"second", 1, 0, -1), symbol(b"first", 0, 0, -1)])];
    assert_eq!(resolution::ordered(&modules, &files).unwrap(), [vec![30, 7]]);
}
#[test]
fn ordered_resolutions_validate_counts_and_preserve_other_bits() {
    let files = [file(vec![symbol(b"defined", 0, 0, -1), symbol(b"undefined", 1, 0, -1)])];
    for bits in [&[][..], &[7][..], &[7, 7, 7][..]] {
        let modules = module(Symbols::Ordered(bits));
        assert!(resolution::ordered(&modules, &files).unwrap_err().to_string().contains("resolution count"));
    }
    let modules = module(Symbols::Ordered(&[31, 31]));
    assert_eq!(resolution::ordered(&modules, &files).unwrap(), [vec![31, 30]]);
    assert!(resolution::ordered(&modules, &[]).unwrap_err().to_string().contains("module count"));
}
#[test]
fn missing_named_resolution_is_reported_before_compilation() {
    let modules = module(Symbols::Named(BTreeMap::new()));
    let files = [file(vec![symbol(b"missing", 0, 0, -1)])];
    assert_eq!(resolution::ordered(&modules, &files).unwrap_err().to_string(), "missing resolution for missing");
}

#[test]
fn coff_weak_any_keeps_last_ir_definition() {
    for flags in [2, 18] {
        let files = [file(vec![symbol(b"wf", flags, 0, -1)]), file(vec![symbol(b"wf", flags, 0, -1)])];
        let bits = resolutions(&files, false, &[], &[], &[]).unwrap();
        assert_eq!(bits, if flags == 18 { [vec![4], vec![5]] } else { [vec![5], vec![4]] });
    }
}

#[test]
fn coff_kept_comdat_definition_beats_ordinary_weak_in_both_orders() {
    for format in [0, 16] {
        for reverse in [false, true] {
            for probe in [false, true] {
                for rejected in [false, true] {
                    let comdat = File {
                        groups: vec![group(b"group", if rejected { 2 } else { 0 })],
                        symbols: vec![symbol(b"f", 2 | format, 0, 0)],
                    };
                    let weak = file(vec![symbol(b"f", 2 | format, 0, -1)]);
                    let files = if reverse { [weak, comdat] } else { [comdat, weak] };
                    let bits = resolutions(&files, probe, &[], &[], &[]).unwrap();
                    let comdat_at = usize::from(reverse);
                    let weak_at = usize::from(!reverse);
                    let winner = if rejected && !probe {
                        weak_at
                    } else if format == 16 {
                        comdat_at
                    } else {
                        0
                    };
                    assert_eq!(
                        bits[winner][0] & 1,
                        1,
                        "format={format} reverse={reverse} probe={probe} rejected={rejected}"
                    );
                    assert_eq!(bits[1 - winner][0] & 1, 0);
                }
            }
        }
    }
}

#[test]
fn selected_coff_groups_survive_without_preserving_unrelated_definitions() {
    let files = [File {
        groups: vec![group(b"chosen", 4), group(b"ordinary", 0)],
        symbols: vec![
            symbol(b"chosen", 18, 0, 0),
            symbol(b"associate", 16, 0, 0),
            symbol(b"ordinary", 18, 0, 1),
            symbol(b"unrelated", 16, 0, -1),
        ],
    }];
    assert_eq!(resolutions(&files, false, &[], &[], &[]).unwrap(), [vec![7, 7, 5, 5]]);
}

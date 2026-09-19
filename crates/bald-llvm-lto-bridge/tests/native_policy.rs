// Exercise policy without LLVM so winner and visibility rules stay reviewable.
#[path = "../src/native.rs"]
mod native;
use native::{File, Group, Symbol, plan};
fn symbol(name: &'static [u8], flags: u32, size: u64, comdat: i64) -> Symbol<'static> {
    Symbol {
        name: name.into(),
        flags,
        common_size: size,
        comdat,
    }
}
fn file(symbols: Vec<Symbol<'static>>) -> File<'static> {
    File {
        groups: vec![],
        symbols,
    }
}
fn resolutions(
    files: &[File<'_>],
    probe: bool,
    native: &[&[u8]],
    visible: &[&[u8]],
    interposable: &[&[u8]],
) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut result = vec![vec![]; files.len()];
    plan(
        if probe { 2 } else { 1 },
        files,
        native,
        visible,
        interposable,
        |kind, module, bytes| {
            assert_eq!(kind, 2);
            result[module] = bytes.to_vec();
        },
    )?;
    Ok(result)
}
#[test]
fn strong_weak_common_and_undefined_winners() {
    let files = [
        file(vec![
            symbol(b"strong", 2, 0, -1),
            symbol(b"common", 4, 4, -1),
            symbol(b"missing", 1, 0, -1),
        ]),
        file(vec![
            symbol(b"strong", 0, 0, -1),
            symbol(b"common", 4, 8, -1),
        ]),
    ];
    assert_eq!(
        resolutions(&files, false, &[], &[], &[]).unwrap(),
        [vec![4, 4, 0], vec![5, 5]]
    );
    let duplicate = [
        file(vec![symbol(b"x", 0, 0, -1)]),
        file(vec![symbol(b"x", 0, 0, -1)]),
    ];
    assert!(
        resolutions(&duplicate, false, &[], &[], &[])
            .unwrap_err()
            .to_string()
            .contains("duplicate LLVM symbol: x")
    );
}
#[test]
fn visibility_interposition_and_probes() {
    let files = [file(vec![
        symbol(b"native", 0, 0, -1),
        symbol(b"export", 0, 0, -1),
        symbol(b"dynamic", 0, 0, -1),
        symbol(b"used", 8, 0, -1),
    ])];
    assert_eq!(
        resolutions(&files, false, &[b"native"], &[b"export"], &[b"dynamic"]).unwrap(),
        [vec![11, 7, 9, 7]]
    );
    assert_eq!(
        resolutions(&files, true, &[], &[], &[]).unwrap(),
        [vec![11; 4]]
    );
}
#[test]
fn dependent_groups_are_probed_and_any_groups_keep_first() {
    let make = || File {
        groups: vec![
            Group {
                name: b"any".as_slice().into(),
                flags: 0,
            },
            Group {
                name: b"largest".as_slice().into(),
                flags: 1,
            },
            Group {
                name: b"native".as_slice().into(),
                flags: 0,
            },
        ],
        symbols: vec![],
    };
    let mut events = vec![];
    plan(
        0,
        &[make(), make()],
        &[b"native"],
        &[],
        &[],
        |kind, module, bytes| events.push((kind, module, bytes.to_vec())),
    )
    .unwrap();
    assert_eq!(
        events,
        vec![
            (0, 0, b"largest".to_vec()),
            (0, 0, b"native".to_vec()),
            (1, 1, b"any".to_vec())
        ]
    );
}
#[test]
fn rejected_groups_and_unrelated_native_associates() {
    let make = |flags| File {
        groups: vec![Group {
            name: b"leader".as_slice().into(),
            flags,
        }],
        symbols: vec![symbol(b"leader", 0, 0, 0), symbol(b"associate", 0, 0, 0)],
    };
    let files = [make(2), make(0)];
    assert_eq!(
        resolutions(&files, false, &[b"leader"], &[], &[]).unwrap(),
        [vec![6, 4], vec![7, 5]]
    );
    assert_eq!(
        resolutions(&files, false, &[b"associate"], &[], &[]).unwrap(),
        [vec![4, 10], vec![5, 11]]
    );
}

#[path = "../src/resolution.rs"]
mod resolution;
use bald_lto_request::decode::{DecodedModule, Symbols};
use std::collections::BTreeMap;

#[test]
fn named_resolutions_follow_llvm_order_and_clear_undefined_prevailing() {
    let modules = [DecodedModule {
        identifier: b"input",
        symbols: Symbols::Named(BTreeMap::from([
            (b"first".as_slice(), 7),
            (b"second".as_slice(), 31),
        ])),
    }];
    let files = [file(vec![
        symbol(b"second", 1, 0, -1),
        symbol(b"first", 0, 0, -1),
    ])];
    assert_eq!(
        resolution::ordered(&modules, &files).unwrap(),
        [vec![30, 7]]
    );
}
#[test]
fn ordered_resolutions_validate_counts_and_preserve_other_bits() {
    let files = [file(vec![
        symbol(b"defined", 0, 0, -1),
        symbol(b"undefined", 1, 0, -1),
    ])];
    for bits in [&[][..], &[7][..], &[7, 7, 7][..]] {
        let modules = [DecodedModule {
            identifier: b"input",
            symbols: Symbols::Ordered(bits),
        }];
        assert!(
            resolution::ordered(&modules, &files)
                .unwrap_err()
                .to_string()
                .contains("resolution count")
        );
    }
    let modules = [DecodedModule {
        identifier: b"input",
        symbols: Symbols::Ordered(&[31, 31]),
    }];
    assert_eq!(
        resolution::ordered(&modules, &files).unwrap(),
        [vec![31, 30]]
    );
    assert!(
        resolution::ordered(&modules, &[])
            .unwrap_err()
            .to_string()
            .contains("module count")
    );
}
#[test]
fn missing_named_resolution_is_reported_before_compilation() {
    let modules = [DecodedModule {
        identifier: b"input",
        symbols: Symbols::Named(BTreeMap::new()),
    }];
    let files = [file(vec![symbol(b"missing", 0, 0, -1)])];
    assert_eq!(
        resolution::ordered(&modules, &files)
            .unwrap_err()
            .to_string(),
        "missing resolution for missing"
    );
}

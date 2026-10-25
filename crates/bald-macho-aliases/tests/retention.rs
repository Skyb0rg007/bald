mod reference;

use bald_macho_aliases::resolve::resolve;
use bald_macho_core::Def;
use bald_macho_ids::{DylibOrdinal, InputSectionId, ObjectId};
use bald_macho_link_synthetics::common::Definition;
use bald_macho_names::{NameId, NameTable};
use rustc_hash::FxHashMap;
use std::cell::RefCell;

fn aliases(case: usize) -> Vec<(String, String)> {
    let count = case % 129;
    let mut state = (case as u64 + 1) * 7919;
    let mut pairs: Vec<_> = (0..count)
        .map(|i| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let real = if state.is_multiple_of(5) || i == 0 {
                format!("root{}", state % 4)
            } else {
                format!("alias{}", state as usize % count)
            };
            let alias = format!("alias{}", if case.is_multiple_of(13) { i / 2 } else { i });
            (real, alias)
        })
        .collect();
    if case.is_multiple_of(2) {
        pairs.reverse();
    }
    pairs
}

type Targets = Vec<(usize, usize)>;
type DefFields = (u8, usize, usize, u64);
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    outcome: Result<(Targets, Targets), String>,
    globals: Vec<(usize, DefFields)>,
    names: Vec<Option<usize>>,
    count: usize,
    required: Vec<usize>,
}
fn target_fields(map: FxHashMap<NameId, NameId>) -> Targets {
    let mut rows: Vec<_> = map
        .into_iter()
        .map(|(a, b)| (a.index(), b.index()))
        .collect();
    rows.sort_unstable();
    rows
}
fn definition_fields(d: Def) -> DefFields {
    match d {
        Def::Section { obj, sect, value } => (0, obj.index(), sect.index(), value),
        Def::Common { addr } => (1, 0, 0, addr),
        Def::Absolute { value } => (2, 0, 0, value),
    }
}
fn snapshot(aliases: &[(String, String)], case: usize, filter: usize, original: bool) -> Snapshot {
    let mut names = NameTable::default();
    let roots: Vec<_> = (0..4)
        .map(|i| names.intern_unchecked(format!("root{i}").as_bytes()))
        .collect();
    let mut globals = FxHashMap::default();
    globals.insert(
        roots[0],
        match case % 3 {
            0 => Def::Absolute { value: u64::MAX },
            1 => Def::Common { addr: 4096 },
            _ => Def::Section {
                obj: ObjectId::from_usize_unchecked(7),
                sect: InputSectionId::from_usize_unchecked(3),
                value: u64::MAX,
            },
        },
    );
    let mut commons = FxHashMap::default();
    commons.insert(
        roots[1],
        Definition {
            size: 8,
            align: 8,
            private: false,
            object: 0,
        },
    );
    let mut imports = FxHashMap::default();
    imports.insert(roots[2], DylibOrdinal::SELF);
    if case.is_multiple_of(11)
        && let Some((_, alias)) = aliases.first()
    {
        globals.insert(
            names.intern_unchecked(alias.as_bytes()),
            Def::Absolute { value: 99 },
        );
    }
    let required = RefCell::new(Vec::new());
    let predicate = |id: NameId| {
        required.borrow_mut().push(id.index());
        match filter {
            0 => true,
            1 => id.index().is_multiple_of(2),
            _ => false,
        }
    };
    let result = if original {
        reference::resolve::resolve(
            aliases,
            &commons,
            &mut globals,
            &mut names,
            &imports,
            false,
            predicate,
        )
        .map(|r| (target_fields(r.commons), target_fields(r.imports)))
    } else {
        resolve(
            aliases,
            &commons,
            &mut globals,
            &mut names,
            &imports,
            false,
            predicate,
        )
        .map(|r| (target_fields(r.commons), target_fields(r.imports)))
    };
    let outcome = result.map_err(|e| e.to_string());
    let mut globals: Vec<_> = globals
        .into_iter()
        .map(|(id, d)| (id.index(), definition_fields(d)))
        .collect();
    globals.sort_unstable();
    let bindings = aliases
        .iter()
        .flat_map(|(a, b)| [a, b])
        .map(|name| names.find(name.as_bytes()).map(NameId::index))
        .collect();
    Snapshot {
        outcome,
        globals,
        names: bindings,
        count: names.len(),
        required: required.into_inner(),
    }
}

#[test]
fn resolution_preserves_results_partial_state_errors_and_name_ids() {
    for case in 0..300 {
        let aliases = aliases(case);
        for filter in 0..3 {
            assert_eq!(
                snapshot(&aliases, case, filter, false),
                snapshot(&aliases, case, filter, true),
                "case={case} filter={filter}"
            );
        }
    }
    // Explicit reverse chains through local, common and import definitions.
    for root in 0..4 {
        let mut aliases: Vec<_> = (0..257)
            .map(|i| {
                (
                    if i == 0 {
                        format!("root{root}")
                    } else {
                        format!("alias{}", i - 1)
                    },
                    format!("alias{i}"),
                )
            })
            .collect();
        aliases.reverse();
        assert_eq!(
            snapshot(&aliases, 1, 0, false),
            snapshot(&aliases, 1, 0, true)
        );
    }
}

#[test]
fn touched_alias_closure_matches_frozen_scans_on_arbitrary_graphs() {
    use bald_macho_aliases::expand_names;
    use rustc_hash::FxHashSet;
    let roots: Vec<_> = (0..4).map(|i| format!("root{i}").into_bytes()).collect();
    for case in 0..600 {
        let aliases = aliases(case);
        for mask in [0, 1, 5, 15] {
            let mut expected: FxHashSet<&[u8]> = roots
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, name)| name.as_slice())
                .collect();
            if case % 3 == 0 {
                expected.extend(aliases.iter().step_by(7).map(|(_, name)| name.as_bytes()));
            }
            let mut actual = expected.clone();
            reference::expand::expand_names(&mut expected, &aliases);
            expand_names(&mut actual, &aliases);
            assert_eq!(actual, expected, "case={case}, mask={mask}");
        }
    }
    let mut chain: Vec<_> = (0..2048)
        .map(|i| {
            (
                if i == 0 {
                    "root0".into()
                } else {
                    format!("alias{}", i - 1)
                },
                format!("alias{i}"),
            )
        })
        .collect();
    chain.reverse();
    chain.extend([
        ("absent".into(), "cycle".into()),
        ("cycle".into(), "absent".into()),
    ]);
    let mut expected = FxHashSet::from_iter([roots[0].as_slice()]);
    let mut actual = expected.clone();
    reference::expand::expand_names(&mut expected, &chain);
    expand_names(&mut actual, &chain);
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), 2049);
}

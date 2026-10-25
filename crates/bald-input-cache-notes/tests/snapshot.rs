use bald_input_cache_notes::dependencies::Ledger;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
};

#[test]
fn cached_snapshot_ranks_preserve_path_order_and_first_spelling() {
    for count in [0usize, 1, 32, 257] {
        for ranked in [false, true] {
            let ledger = Ledger::new(true);
            let mut recorded = Vec::new();
            let mut positions = HashMap::new();
            let mut sequence = HashMap::new();
            for i in 0..count * 3 {
                let id = i * 79 % count;
                let path = PathBuf::from(if i.is_multiple_of(2) {
                    format!("obj//./module{id}.o")
                } else {
                    format!("obj/module{id}.o")
                });
                ledger.record(&path);
                recorded.push(path.clone());
                if ranked && !id.is_multiple_of(3) {
                    let group = (id % 2, id % 7);
                    let next = sequence.entry(group).or_insert(0);
                    let position = (group.0, group.1, *next);
                    *next += 1;
                    ledger.note(&path, group);
                    positions
                        .entry(path)
                        .and_modify(|old: &mut (usize, usize, usize)| {
                            *old = (*old).min(position);
                        })
                        .or_insert(position);
                }
            }
            let mut seen = HashSet::new();
            let mut expected: Vec<_> = recorded
                .into_iter()
                .filter(|p| seen.insert(p.clone()))
                .collect();
            if !positions.is_empty() {
                let rank = |p: &PathBuf| {
                    positions
                        .get(p)
                        .copied()
                        .unwrap_or((usize::MAX, usize::MAX, usize::MAX))
                };
                expected.sort_unstable_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.cmp(b)));
            }
            let actual = ledger.snapshot();
            // Compare byte spellings too: Path equality normalizes aliases.
            assert_eq!(
                actual.iter().map(|p| p.as_os_str()).collect::<Vec<_>>(),
                expected.iter().map(|p| p.as_os_str()).collect::<Vec<_>>()
            );
            assert_eq!(ledger.snapshot(), actual);
        }
    }
    let disabled = Ledger::new(false);
    disabled.record(&PathBuf::from("ignored.o"));
    assert!(disabled.snapshot().is_empty());
}

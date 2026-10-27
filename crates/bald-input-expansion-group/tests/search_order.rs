use bald_input_expansion_group::RawGroup;
use bald_input_script::ImplicitScript;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn lists() -> Vec<Vec<PathBuf>> {
    let mut lists = vec![Vec::new()];
    for _ in 0..3 {
        let previous = lists.clone();
        for prefix in previous {
            for name in ["a", "a/.", "b"] {
                let mut next = prefix.clone();
                next.push(PathBuf::from(name));
                if !lists.iter().any(|list| {
                    list.iter()
                        .map(|p| p.as_os_str())
                        .eq(next.iter().map(|p| p.as_os_str()))
                }) {
                    lists.push(next);
                }
            }
        }
    }
    lists
}
fn first_order<'a>(paths: impl Iterator<Item = &'a PathBuf>) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    paths
        .filter(|path| seen.insert(path.as_os_str().to_owned()))
        .cloned()
        .collect()
}
#[test]
fn replay_proof_preserves_every_first_occurrence_order_for_short_directory_lists() {
    let lists = lists();
    for base in &lists {
        for earlier in &lists {
            for own in &lists {
                let group = RawGroup::Script(
                    Vec::new(),
                    0,
                    vec![ImplicitScript {
                        replay_search_dirs: Some(own.clone()),
                        ..Default::default()
                    }],
                    0,
                );
                let positions: Vec<_> = earlier.iter().cloned().map(|dir| (0, dir)).collect();
                assert_eq!(
                    group.search_dirs_redundant(base, &positions),
                    first_order(base.iter().chain(earlier).chain(own))
                        .iter()
                        .map(|p| p.as_os_str())
                        .eq(first_order(base.iter().chain(own))
                            .iter()
                            .map(|p| p.as_os_str())),
                    "base={base:?} earlier={earlier:?} own={own:?}"
                );
            }
        }
    }
}
#[test]
fn unclassified_scripts_never_claim_a_directory_proof() {
    let group = RawGroup::Script(Vec::new(), 0, vec![ImplicitScript::default()], 0);
    assert!(!group.search_dirs_redundant(&[], &[]));
}

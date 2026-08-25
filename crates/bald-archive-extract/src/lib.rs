//! Format-neutral lazy archive reachability.
//!
//! Object formats disagree about how symbols and archive members are encoded,
//! but the extraction rule is the same: start from unresolved roots, pull the
//! first member that defines one, add all of that member's definitions and
//! unresolved references, and continue to a fixpoint.

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};
use std::hash::Hash;

/// The externally visible symbol state of one archive member.
pub struct Symbols<K> {
    pub defined: Vec<K>,
    pub undefined: Vec<K>,
}

impl<K> Default for Symbols<K> {
    fn default() -> Self {
        Self {
            defined: Vec::new(),
            undefined: Vec::new(),
        }
    }
}

/// Pull every archive member reachable from `roots`.
///
/// `definer` maps a symbol to the first member that can provide it. `load`
/// performs the format-specific work when that member is selected: parsing it,
/// optionally reporting why it was loaded, and returning its symbol state.
/// Definitions from eager command-line objects are supplied up front so an
/// archive never overrides an already-satisfied reference.
pub fn extract<K, M, I, F>(
    mut defined: FxHashSet<K>,
    roots: I,
    definer: &FxHashMap<K, M>,
    mut load: F,
) -> Result<FxHashSet<M>>
where
    K: Clone + Eq + Hash,
    M: Copy + Eq + Hash,
    I: IntoIterator<Item = K>,
    F: FnMut(M, &K) -> Result<Symbols<K>>,
{
    let mut wanted = FxHashSet::default();
    let mut queue = Vec::new();
    for root in roots {
        if wanted.insert(root.clone()) {
            queue.push(root);
        }
    }

    let mut pulled = FxHashSet::default();
    while let Some(name) = queue.pop() {
        if defined.contains(&name) {
            continue;
        }
        let Some(&member) = definer.get(&name) else {
            continue;
        };
        if !pulled.insert(member) {
            continue;
        }

        let symbols = load(member, &name)?;
        defined.extend(symbols.defined);
        for undefined in symbols.undefined {
            if wanted.insert(undefined.clone()) {
                queue.push(undefined);
            }
        }
    }
    Ok(pulled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }

    #[test]
    fn extracts_transitive_members_but_not_unreferenced_ones() {
        let definer = FxHashMap::from_iter([(key("a"), 0), (key("b"), 1), (key("idle"), 2)]);
        let pulled = extract(FxHashSet::default(), [key("a")], &definer, |member, _| {
            Ok(match member {
                0 => Symbols {
                    defined: vec![key("a")],
                    undefined: vec![key("b")],
                },
                1 => Symbols {
                    defined: vec![key("b")],
                    undefined: Vec::new(),
                },
                2 => Symbols {
                    defined: vec![key("idle")],
                    undefined: Vec::new(),
                },
                _ => unreachable!(),
            })
        })
        .unwrap();

        assert_eq!(pulled, FxHashSet::from_iter([0, 1]));
    }

    #[test]
    fn eager_and_new_member_definitions_prevent_redundant_pulls() {
        // Member 1 defines both `a` and `b`, while the archive index names an
        // earlier member as `b`'s first provider. Pulling 1 for `a` must satisfy
        // the queued `b` root too. `eager` is already supplied on the command
        // line and must not pull member 2 at all.
        let definer = FxHashMap::from_iter([(key("b"), 0), (key("a"), 1), (key("eager"), 2)]);
        let defined = FxHashSet::from_iter([key("eager")]);
        // LIFO queue: `a` is examined first and member 1 defines `b` before
        // the queued `b` root is visited.
        let roots = [key("eager"), key("b"), key("a")];
        let pulled = extract(defined, roots, &definer, |member, _| {
            Ok(match member {
                0 => Symbols {
                    defined: vec![key("b")],
                    undefined: Vec::new(),
                },
                1 => Symbols {
                    defined: vec![key("a"), key("b")],
                    undefined: Vec::new(),
                },
                2 => Symbols {
                    defined: vec![key("eager")],
                    undefined: Vec::new(),
                },
                _ => unreachable!(),
            })
        })
        .unwrap();

        assert_eq!(pulled, FxHashSet::from_iter([1]));
    }

    #[test]
    fn reports_the_symbol_that_triggered_each_pull() {
        let definer = FxHashMap::from_iter([(key("top"), 0), (key("deep"), 1)]);
        let mut reasons = Vec::new();
        extract(
            FxHashSet::default(),
            [key("top")],
            &definer,
            |member, reason| {
                reasons.push((member, reason.clone()));
                Ok(match member {
                    0 => Symbols {
                        defined: vec![key("top")],
                        undefined: vec![key("deep")],
                    },
                    1 => Symbols {
                        defined: vec![key("deep")],
                        undefined: Vec::new(),
                    },
                    _ => unreachable!(),
                })
            },
        )
        .unwrap();

        assert_eq!(reasons, vec![(0, key("top")), (1, key("deep"))]);
    }
}

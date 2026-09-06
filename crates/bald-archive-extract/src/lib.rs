//! Format-neutral lazy archive reachability.
//!
//! Object formats disagree about how symbols and archive members are encoded,
//! but the extraction rule is the same: start from unresolved roots, pull the
//! first member that defines one, add all of that member's definitions and
//! unresolved references, and continue to a fixpoint.

use anyhow::{Context, Result};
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

/// Borrow symbol IDs from either an owned summary or a cached shared summary.
/// Extraction consumes the slices before asking the loader for another member.
pub trait SymbolIds {
    fn defined(&self) -> &[usize];
    fn undefined(&self) -> &[usize];
}
impl SymbolIds for Symbols<usize> {
    fn defined(&self) -> &[usize] {
        &self.defined
    }
    fn undefined(&self) -> &[usize] {
        &self.undefined
    }
}
impl<T: SymbolIds> SymbolIds for std::sync::Arc<T> {
    fn defined(&self) -> &[usize] {
        (**self).defined()
    }
    fn undefined(&self) -> &[usize] {
        (**self).undefined()
    }
}

/// The same ordered extraction for callers that have interned dense symbol IDs.
/// Keep defined/wanted bits together instead of hashing every repeated name ID.
/// Newly parsed members may introduce IDs beyond the initial interner size.
pub fn extract_ids<M, D, I, F, S>(
    symbol_count: usize,
    defined: D,
    roots: I,
    definer: &FxHashMap<usize, M>,
    load: F,
) -> Result<FxHashSet<M>>
where
    M: Copy + Eq + Hash,
    D: IntoIterator<Item = usize>,
    I: IntoIterator<Item = usize>,
    F: FnMut(M, &usize) -> Result<S>,
    S: SymbolIds,
{
    extract_ids_lookup(
        symbol_count,
        defined,
        roots,
        |id| definer.get(&id).copied(),
        load,
    )
}

/// Dense-table variant that does not hash an already-interned symbol ID.
pub fn extract_ids_lookup<M, D, I, F, S>(
    symbol_count: usize,
    defined: D,
    roots: I,
    definer: impl Fn(usize) -> Option<M>,
    load: F,
) -> Result<FxHashSet<M>>
where
    M: Copy + Eq + Hash,
    D: IntoIterator<Item = usize>,
    I: IntoIterator<Item = usize>,
    F: FnMut(M, &usize) -> Result<S>,
    S: SymbolIds,
{
    Ok(extract_ids_with_state(symbol_count, defined, roots, definer, load)?.0)
}

/// Reachability bits retained for fallback-alias resolution after extraction.
pub struct IdState(Vec<u8>);

impl IdState {
    pub fn is_defined(&self, id: usize) -> bool {
        self.0.get(id).is_some_and(|state| state & 1 != 0)
    }
    pub fn referenced_undefined(&self, id: usize) -> bool {
        self.0.get(id).is_some_and(|state| state & 3 == 2)
    }
}

/// Return the computed definition/reference state as well as selected members.
pub fn extract_ids_with_state<M, D, I, F, S>(
    symbol_count: usize,
    defined: D,
    roots: I,
    definer: impl Fn(usize) -> Option<M>,
    mut load: F,
) -> Result<(FxHashSet<M>, IdState)>
where
    M: Copy + Eq + Hash,
    D: IntoIterator<Item = usize>,
    I: IntoIterator<Item = usize>,
    F: FnMut(M, &usize) -> Result<S>,
    S: SymbolIds,
{
    fn mark(state: &mut Vec<u8>, id: usize, bit: u8) -> Result<bool> {
        if id >= state.len() {
            let end = id.checked_add(1).context("archive symbol ID overflow")?;
            state.try_reserve(end - state.len())?;
            state.resize(end, 0);
        }
        let previous = state[id];
        state[id] |= bit;
        Ok(previous & bit == 0)
    }
    let mut state = Vec::new();
    state.try_reserve(symbol_count)?;
    state.resize(symbol_count, 0);
    for id in defined {
        mark(&mut state, id, 1)?;
    }
    let mut queue = Vec::new();
    for root in roots {
        if mark(&mut state, root, 2)? {
            queue.push(root);
        }
    }
    let mut pulled = FxHashSet::default();
    while let Some(name) = queue.pop() {
        if state[name] & 1 != 0 {
            continue;
        }
        let Some(member) = definer(name) else {
            continue;
        };
        if !pulled.insert(member) {
            continue;
        }
        let symbols = load(member, &name)?;
        for &id in symbols.defined() {
            mark(&mut state, id, 1)?;
        }
        for &id in symbols.undefined() {
            if mark(&mut state, id, 2)? {
                queue.push(id);
            }
        }
    }
    Ok((pulled, IdState(state)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dense_ids_preserve_generic_extraction_order_and_reasons() {
        for seed in 0..64u64 {
            let mut random = seed + 1;
            let mut next = || {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                ((random >> 32) as usize) % 256
            };
            let members: Vec<_> = (0..64)
                .map(|i| Symbols {
                    defined: vec![i * 4, i * 4 + 1, i * 4 + 2, i * 4 + 3, next()],
                    undefined: (0..16).map(|_| next()).collect(),
                })
                .collect();
            let definer = (0..256).map(|id| (id, id / 4)).collect();
            let roots: Vec<_> = (0..48).map(|_| next()).collect();
            let eager = vec![next(), next(), next()];
            let mut generic_order = Vec::new();
            let mut dense_order = Vec::new();
            let load = |member: usize, reason: &usize, order: &mut Vec<_>| {
                order.push((member, *reason));
                Ok(Symbols {
                    defined: members[member].defined.clone(),
                    undefined: members[member].undefined.clone(),
                })
            };
            let generic = extract(
                eager.iter().copied().collect(),
                roots.clone(),
                &definer,
                |member, reason| load(member, reason, &mut generic_order),
            )
            .unwrap();
            let dense = extract_ids(0, eager, roots, &definer, |member, reason| {
                load(member, reason, &mut dense_order)
            })
            .unwrap();
            assert_eq!(generic, dense, "seed {seed}");
            assert_eq!(generic_order, dense_order, "seed {seed}");
        }
    }

    #[test]
    fn retained_state_tracks_late_import_spellings_and_unresolved_alias_roots() {
        let (pulled, state) = extract_ids_with_state(
            2,
            [0],
            [0, 1],
            |id| (id == 1).then_some(7),
            |_, _| {
                Ok(Symbols {
                    defined: vec![1, 1000],
                    undefined: vec![1000, 1001],
                })
            },
        )
        .unwrap();
        assert_eq!(pulled, [7].into_iter().collect());
        for id in [0, 1, 1000] {
            assert!(state.is_defined(id));
            assert!(!state.referenced_undefined(id));
        }
        assert!(state.referenced_undefined(1001));
        assert!(!state.is_defined(1001));
        assert!(!state.referenced_undefined(2000));
    }

    #[test]
    fn dense_ids_handle_new_member_names_and_propagate_errors() {
        let definer = [(0, 0), (1000, 1)].into_iter().collect();
        let mut order = Vec::new();
        extract_ids(1, [], [0, 0], &definer, |member, reason| {
            order.push((member, *reason));
            Ok(Symbols {
                defined: vec![*reason],
                undefined: if member == 0 { vec![1000] } else { vec![0] },
            })
        })
        .unwrap();
        assert_eq!(order, vec![(0, 0), (1, 1000)]);
        assert!(
            extract_ids(0, [], [0], &definer, |_, _| -> Result<Symbols<usize>> {
                anyhow::bail!("bad member")
            })
            .is_err()
        );
        assert!(
            extract_ids(
                0,
                [],
                [usize::MAX],
                &definer,
                |_, _| -> Result<Symbols<usize>> { unreachable!() }
            )
            .is_err()
        );
    }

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

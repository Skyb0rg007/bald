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

/// Reachability bits retained for fallback-alias resolution after extraction.
pub struct IdState {
    bits: Vec<u8>,
    unresolved_claims: Vec<usize>,
}

impl IdState {
    /// Empty state sized for the current symbol interner; later IDs can grow it.
    pub fn new(symbol_count: usize) -> Result<Self> {
        let mut bits = Vec::new();
        bits.try_reserve(symbol_count)?;
        bits.resize(symbol_count, 0);
        Ok(Self {
            bits,
            unresolved_claims: Vec::new(),
        })
    }

    /// Supply definitions established by the caller, including remembered
    /// archive claims that its full restart would treat as eager definitions.
    pub fn add_definitions(&mut self, defined: impl IntoIterator<Item = usize>) -> Result<()> {
        for id in defined {
            mark(&mut self.bits, id, 1)?;
        }
        Ok(())
    }

    /// Whether every visited archive claim is now satisfied. Unhandled claims
    /// require the caller's full restart so their original order is preserved.
    pub fn can_extend(&self) -> bool {
        self.unresolved_claims.iter().all(|&id| self.is_defined(id))
    }

    pub fn is_defined(&self, id: usize) -> bool {
        self.bits.get(id).is_some_and(|state| state & 1 != 0)
    }
    pub fn referenced_undefined(&self, id: usize) -> bool {
        self.bits.get(id).is_some_and(|state| state & 3 == 2)
    }
}

/// Return the computed definition/reference state as well as selected members.
pub fn extract_ids_with_state<M, D, I, F, S>(
    symbol_count: usize,
    defined: D,
    roots: I,
    definer: impl Fn(usize) -> Option<M>,
    load: F,
) -> Result<(FxHashSet<M>, IdState)>
where
    M: Copy + Eq + Hash,
    D: IntoIterator<Item = usize>,
    I: IntoIterator<Item = usize>,
    F: FnMut(M, &usize) -> Result<S>,
    S: SymbolIds,
{
    extend_ids_with_state(IdState::new(symbol_count)?, defined, roots, definer, load)
}

/// Continue a completed extraction with additional roots and eager definitions.
/// The definer table must be unchanged, and all earlier definitions must remain
/// live. In particular, adding archives or replacing an entry point requires a
/// fresh extraction. Previously unresolved names need not be revisited because
/// the same table still cannot provide them. Check `IdState::can_extend` first:
/// malformed archive claims require the caller's original restart behavior.
pub fn extend_ids_with_state<M, D, I, F, S>(
    previous: IdState,
    defined: D,
    roots: I,
    mut definer: impl FnMut(usize) -> Option<M>,
    mut load: F,
) -> Result<(FxHashSet<M>, IdState)>
where
    M: Copy + Eq + Hash,
    D: IntoIterator<Item = usize>,
    I: IntoIterator<Item = usize>,
    F: FnMut(M, &usize) -> Result<S>,
    S: SymbolIds,
{
    anyhow::ensure!(
        previous.can_extend(),
        "cannot extend unresolved archive claims"
    );
    let mut state = previous.bits;
    let mut unresolved_claims = Vec::new();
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
            // Another name claims an already selected member, but that member
            // did not define it. A restart may need to process this claim.
            unresolved_claims.push(name);
            continue;
        }
        let symbols = load(member, &name)?;
        for &id in symbols.defined() {
            mark(&mut state, id, 1)?;
        }
        if state[name] & 1 == 0 {
            unresolved_claims.push(name);
        }
        for &id in symbols.undefined() {
            if mark(&mut state, id, 2)? {
                queue.push(id);
            }
        }
    }
    Ok((
        pulled,
        IdState {
            bits: state,
            unresolved_claims,
        },
    ))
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
    fn alias_continuations_match_full_restarts_in_order_and_state() {
        for seed in 0..64u64 {
            let mut random = seed + 1;
            let mut next = || {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                ((random >> 32) as usize) % 320
            };
            let members: Vec<_> = (0..64)
                .map(|i| Symbols {
                    defined: (i * 4..i * 4 + 4).collect(),
                    undefined: (0..3).map(|_| next()).collect(),
                })
                .collect();
            let lookup = |id| (id < 256).then_some(id / 4);
            let eager_objects = vec![next(), next()];
            let object_roots = vec![next(), next()];
            let mut aliases = Vec::new();
            let mut state = IdState::new(1).unwrap();
            let mut selected: Vec<usize> = Vec::new();
            for round in 0..4 {
                aliases.extend([next(), next(), 1000 + round]);
                // Full restarts walk eager objects, selected member summaries,
                // then alias roots, exactly as the PE caller does.
                let mut eager = eager_objects.clone();
                let mut roots = object_roots.clone();
                for &member in &selected {
                    eager.extend(&members[member].defined);
                    roots.extend(&members[member].undefined);
                }
                roots.extend(&aliases);
                let mut restarted_order = Vec::new();
                let mut continued_order = Vec::new();
                let load = |member: usize, reason: &usize, order: &mut Vec<_>| {
                    order.push((member, *reason));
                    Ok(Symbols {
                        defined: members[member].defined.clone(),
                        undefined: members[member].undefined.clone(),
                    })
                };
                let (_, restarted) = extract_ids_with_state(
                    1,
                    eager.iter().copied(),
                    roots.iter().copied(),
                    lookup,
                    |member, reason| load(member, reason, &mut restarted_order),
                )
                .unwrap();
                let (_, continued) = extend_ids_with_state(
                    state,
                    eager.iter().copied(),
                    roots.iter().copied(),
                    lookup,
                    |member, reason| load(member, reason, &mut continued_order),
                )
                .unwrap();
                assert_eq!(
                    restarted_order, continued_order,
                    "seed {seed}, round {round}"
                );
                assert!(continued.can_extend());
                for id in 0..1010 {
                    assert_eq!(restarted.is_defined(id), continued.is_defined(id));
                    assert_eq!(
                        restarted.referenced_undefined(id),
                        continued.referenced_undefined(id)
                    );
                }
                selected.extend(continued_order.into_iter().map(|(member, _)| member));
                state = continued;
            }
        }
    }

    #[test]
    fn malformed_claims_require_a_full_restart() {
        for roots in [vec![0], vec![0, 1]] {
            let (_, state) = extract_ids_with_state(
                0,
                [],
                roots,
                |_| Some(0),
                |_, _| {
                    Ok(Symbols {
                        defined: vec![1],
                        undefined: vec![],
                    })
                },
            )
            .unwrap();
            assert!(!state.can_extend());
            assert!(
                extend_ids_with_state(
                    state,
                    [],
                    [2],
                    |_| Some(0),
                    |_, _| -> Result<Symbols<usize>> { unreachable!() },
                )
                .is_err()
            );
        }
    }

    #[test]
    fn remembered_claims_allow_continuation_without_hiding_other_bad_claims() {
        let lookup = |id| Some(if id < 2 { 0 } else { 1 });
        let (_, mut state) = extract_ids_with_state(0, [], [0, 1], lookup, |_, _| {
            Ok(Symbols {
                defined: vec![1],
                undefined: vec![],
            })
        })
        .unwrap();
        // Member zero was pulled for 1, but also falsely advertised 0. Merely
        // remembering its real trigger cannot hide that unhandled second claim.
        state.add_definitions([1]).unwrap();
        assert!(!state.can_extend());
        // Once the caller has actually handled 0 and established that claim,
        // continuation agrees with a restart using those eager definitions.
        state.add_definitions([0]).unwrap();
        assert!(state.can_extend());
        let mut continued_order = Vec::new();
        let mut restarted_order = Vec::new();
        let load = |member, reason: &usize, order: &mut Vec<_>| {
            order.push((member, *reason));
            Ok(Symbols {
                defined: vec![2],
                undefined: vec![0, 1000],
            })
        };
        let (_, continued) = extend_ids_with_state(state, [], [0, 2], lookup, |member, reason| {
            load(member, reason, &mut continued_order)
        })
        .unwrap();
        let (_, restarted) = extract_ids_with_state(0, [0, 1], [0, 2], lookup, |member, reason| {
            load(member, reason, &mut restarted_order)
        })
        .unwrap();
        assert_eq!(continued_order, restarted_order);
        for id in [0, 1, 2, 1000] {
            assert_eq!(continued.is_defined(id), restarted.is_defined(id));
            assert_eq!(
                continued.referenced_undefined(id),
                restarted.referenced_undefined(id)
            );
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

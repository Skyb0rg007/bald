//! Format-neutral lazy archive reachability.
//!
//! Object formats disagree about how symbols and archive members are encoded,
//! but the extraction rule is the same: start from unresolved roots, pull the
//! first member that defines one, add all of that member's definitions and
//! unresolved references, and continue to a fixpoint.

use anyhow::{Context, Result};
use rustc_hash::{FxHashMap, FxHashSet};
use std::hash::Hash;

use bald_archive_providers::{SymbolState, Symbols};

/// Pull every archive member reachable from `roots`.
///
/// `definer` maps a symbol to the first member that can provide it. `load`
/// performs the format-specific work when that member is selected: parsing it,
/// optionally reporting why it was loaded, and returning its symbol state.
/// Definitions from eager command-line objects are supplied up front so an
/// archive never overrides an already-satisfied reference.
pub fn extract<K, M, I, F>(
    defined: FxHashSet<K>,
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
    let mut state = SymbolState::from_definitions(defined);
    // Selection references and defines on the order of the names the
    // archives define; size both sets for that instead of rehashing.
    state.referenced.reserve(definer.len());
    state.defined.reserve(definer.len());
    let mut queue = Vec::new();
    for root in roots {
        if state.reference(root.clone()) {
            queue.push(root);
        }
    }

    let mut pulled = FxHashSet::default();
    while let Some(name) = queue.pop() {
        if state.is_defined(&name) {
            continue;
        }
        let Some(&member) = definer.get(&name) else {
            continue;
        };
        if !pulled.insert(member) {
            continue;
        }

        let symbols = load(member, &name)?;
        state.add_definitions(symbols.defined);
        for undefined in symbols.undefined {
            if state.reference(undefined.clone()) {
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
/// Keeps defined/wanted bits in a dense table instead of hashing names.
/// Newly parsed members may introduce IDs beyond the initial interner size.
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
#[derive(Default)]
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

    /// Record a reference and report whether it is newly visited.
    pub fn reference(&mut self, id: usize) -> Result<bool> {
        mark(&mut self.bits, id, 2)
    }

    /// Clear live symbols after generated objects are retired. Archive member
    /// selections are owned separately by the extraction policy.
    pub fn clear(&mut self) {
        self.bits.fill(0);
        self.unresolved_claims.clear();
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
fn extract_ids_with_state<M, D, I, F, S>(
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
    let mut load = load;
    extend(
        IdState::new(symbol_count)?,
        defined,
        roots.into_iter().map(|root| (root, false)),
        definer,
        |member, name, _: &Frontier<'_>| load(member, name),
        Order::Stack,
    )
}

/// The order in which pending references pull their members.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    /// The most recent reference first, skipping a name a member selected
    /// meanwhile defined.
    Stack,
    /// lld-link's: a reference to a name nothing defines yet queues the
    /// name's member at once, and queued members load first-in first-out.
    Reference,
}

/// Names waiting on the extraction stack, and the definitions made so far.
/// Each pending name will pull its definer unless a member selected before it
/// defines the name, so a loader can prepare those members ahead of the
/// serial selection order.
pub struct Frontier<'s> {
    queue: &'s [usize],
    state: &'s [u8],
}
impl Frontier<'_> {
    pub fn pending(&self) -> impl Iterator<Item = usize> + '_ {
        self.queue
            .iter()
            .copied()
            .filter(|&name| !self.is_defined(name))
    }
    pub fn is_defined(&self, id: usize) -> bool {
        self.state.get(id).is_some_and(|state| state & 1 != 0)
    }
}

/// Continue a completed extraction with additional roots and eager definitions.
/// The definer table must be unchanged, and all earlier definitions must remain
/// live. In particular, adding archives or replacing an entry point requires a
/// fresh extraction. Previously unresolved names need not be revisited because
/// the same table still cannot provide them. Check `IdState::can_extend` first:
/// malformed archive claims require the caller's original restart behavior.
///
/// Each root carries whether it was already pending when a definition after
/// it on the command line arrived: lld-link and GNU ld then still pull its
/// member, so such a root is queued although `defined` holds it.
pub fn extend_ids_with_state<M, D, I, F, S>(
    previous: IdState,
    defined: D,
    roots: I,
    definer: impl FnMut(usize) -> Option<M>,
    load: F,
) -> Result<(FxHashSet<M>, IdState)>
where
    M: Copy + Eq + Hash,
    D: IntoIterator<Item = usize>,
    I: IntoIterator<Item = (usize, bool)>,
    F: FnMut(M, &usize, &Frontier<'_>) -> Result<S>,
    S: SymbolIds,
{
    // PE selection follows lld-link: when two libraries define a name, the
    // first library's member is pulled (and a duplicate reported) however
    // the referencing object orders its references, and the first-loaded
    // member's COMDAT copies are the ones kept.
    extend(previous, defined, roots, definer, load, Order::Reference)
}

fn extend<M, D, I, F, S>(
    previous: IdState,
    defined: D,
    roots: I,
    mut definer: impl FnMut(usize) -> Option<M>,
    mut load: F,
    order: Order,
) -> Result<(FxHashSet<M>, IdState)>
where
    M: Copy + Eq + Hash,
    D: IntoIterator<Item = usize>,
    I: IntoIterator<Item = (usize, bool)>,
    F: FnMut(M, &usize, &Frontier<'_>) -> Result<S>,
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
    // In reference order a name is queued only while nothing defines it, and
    // `head` is the next to pull; the stack pops from the end instead.
    let wanted = |state: &[u8], id: usize| order == Order::Stack || state[id] & 1 == 0;
    let mut queue = Vec::new();
    let mut head = 0;
    for (root, pending) in roots {
        if mark(&mut state, root, 2)? && (pending || wanted(&state, root)) {
            queue.push(root);
        }
    }
    let mut pulled = FxHashSet::default();
    loop {
        let name = match order {
            Order::Stack => queue.pop(),
            Order::Reference => queue.get(head).copied().inspect(|_| head += 1),
        };
        let Some(name) = name else {
            break;
        };
        if order == Order::Stack && state[name] & 1 != 0 {
            continue;
        }
        let Some(member) = definer(name) else {
            continue;
        };
        if !pulled.insert(member) {
            // Another name claims an already selected member, but that member
            // did not define it. A restart may need to process this claim.
            if state[name] & 1 == 0 {
                unresolved_claims.push(name);
            }
            continue;
        }
        let frontier = Frontier {
            queue: &queue[head..],
            state: &state,
        };
        let symbols = load(member, &name, &frontier)?;
        for &id in symbols.defined() {
            mark(&mut state, id, 1)?;
        }
        if state[name] & 1 == 0 {
            unresolved_claims.push(name);
        }
        for &id in symbols.undefined() {
            if mark(&mut state, id, 2)? && wanted(&state, id) {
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
    use bald_archive_providers::{IdMemberOrder, IdProviders, MemberOrder};
    use std::collections::HashSet;

    fn extract_ids<M: Copy + Eq + Hash, S: SymbolIds>(
        symbol_count: usize,
        defined: impl IntoIterator<Item = usize>,
        roots: impl IntoIterator<Item = usize>,
        definer: &FxHashMap<usize, M>,
        load: impl FnMut(M, &usize) -> Result<S>,
    ) -> Result<FxHashSet<M>> {
        extract_ids_lookup(
            symbol_count,
            defined,
            roots,
            |id| definer.get(&id).copied(),
            load,
        )
    }

    #[test]
    fn dense_presence_can_restart_and_grow_without_stale_reference_bits() {
        let mut state = IdState::new(1).unwrap();
        state.add_definitions([3]).unwrap();
        assert!(state.reference(3).unwrap());
        assert!(!state.reference(3).unwrap());
        assert!(!state.referenced_undefined(3));
        assert!(state.reference(1000).unwrap());
        assert!(state.referenced_undefined(1000));
        state.clear();
        assert!(!state.is_defined(3));
        assert!(!state.referenced_undefined(1000));
        assert!(state.reference(3).unwrap());
        assert!(state.referenced_undefined(3));
        state.add_definitions([3]).unwrap();
        assert!(!state.referenced_undefined(3));
        assert!(state.reference(usize::MAX).is_err());
    }

    #[test]
    fn inspecting_a_provider_does_not_select_or_skip_it() {
        let mut order = MemberOrder::<usize>::new([vec![1, 2], vec![1], vec![3]]);
        assert_eq!(order.first_unselected_provider(&1), Some(0));
        assert_eq!(order.first_unselected_provider(&2), Some(0));
        assert!(!order.is_selected(0));
        assert_eq!(order.first_unselected_provider(&9), None);
        assert_eq!(order.select([&2]), Some(0));
        assert_eq!(order.first_unselected_provider(&1), Some(1));
        assert_eq!(order.first_unselected_provider(&2), None);
        assert_eq!(order.select([&1, &3]), Some(1));
        assert_eq!(order.select([&3]), Some(2));
    }

    #[test]
    fn flat_provider_rows_keep_empty_members_and_duplicate_claims() {
        let mut order = MemberOrder::<usize>::new([vec![7, 7, 8], vec![], vec![7], vec![9, 8]]);
        assert_eq!(
            match &order.order.providers {
                IdProviders::Multiple(rows) => rows.iter().collect::<Vec<_>>(),
                IdProviders::Single(_) => panic!("multiple provider claims expected"),
            },
            [&[0, 0, 2][..], &[0, 3][..], &[3][..],]
        );
        assert_eq!(order.select([&8]), Some(0));
        assert_eq!(order.first_unselected_provider(&7), Some(2));
        assert_eq!(order.first_unselected_provider(&8), Some(3));
        assert_eq!(order.select([&7, &8]), Some(2));
        assert_eq!(order.select([&8]), Some(3));
        assert_eq!(order.first_unselected_provider(&9), None);
        assert!(!order.is_selected(1));
        let empty = MemberOrder::<usize>::new([vec![], vec![]]);
        assert_eq!(empty.first_unselected_provider(&0), None);
    }

    #[test]
    fn member_order_matches_full_scans_with_discarded_claims_and_cycles() {
        for seed in 0..64u64 {
            let mut random = seed + 1;
            let mut next = || {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                ((random >> 32) as usize) % 48
            };
            let claims: Vec<_> = (0..32).map(|i| vec![i, next()]).collect();
            let members: Vec<_> = claims
                .iter()
                .enumerate()
                .map(|(i, names)| Symbols {
                    defined: if i % 5 == 0 { vec![] } else { names.clone() },
                    undefined: vec![next(), next(), next()],
                })
                .collect();
            let roots: Vec<_> = (0..12).map(|_| next()).collect();
            for reverse in [false, true] {
                let mut roots = roots.clone();
                if reverse {
                    roots.reverse();
                }
                let mut state = SymbolState::<usize>::default();
                state.define(0);
                for root in &roots {
                    state.reference(*root);
                }
                let mut extraction = MemberOrder::<usize>::new(claims.clone());
                let mut dense = IdMemberOrder::new(48, claims.clone()).unwrap();
                let mut defined = HashSet::from([0]);
                let mut references = roots.into_iter().collect::<HashSet<_>>();
                let mut selected = [false; 32];
                loop {
                    let expected = claims.iter().enumerate().position(|(i, names)| {
                        !selected[i]
                            && names
                                .iter()
                                .any(|n| references.contains(n) && !defined.contains(n))
                    });
                    let actual = extraction
                        .select(state.references().iter().filter(|n| !state.is_defined(n)));
                    assert_eq!(
                        dense.select(state.references().iter().filter(|n| !state.is_defined(n))),
                        expected,
                        "dense, seed {seed}, reverse {reverse}"
                    );
                    assert_eq!(actual, expected, "seed {seed}, reverse {reverse}");
                    let Some(index) = actual else { break };
                    selected[index] = true;
                    defined.extend(&members[index].defined);
                    references.extend(&members[index].undefined);
                    for &name in &members[index].defined {
                        state.define(name);
                    }
                    for &name in &members[index].undefined {
                        state.reference(name);
                    }
                }
            }
        }
    }

    #[test]
    fn single_provider_domains_keep_empty_slots_and_replaced_roots() {
        let mut order = IdMemberOrder::new(8, [vec![1, 5], vec![3], vec![], vec![7]]).unwrap();
        assert!(matches!(order.providers, IdProviders::Single(_)));
        assert_eq!(order.select([&7, &3]), Some(1));
        assert_eq!(order.select([&7, &1]), Some(0));
        assert_eq!(order.first_unselected_provider(&5), None);
        for id in [0, 2, 4, 6, 8, usize::MAX] {
            assert_eq!(order.first_unselected_provider(&id), None);
        }
        assert_eq!(order.select([&7]), Some(3));
        assert_eq!(order.select([&1, &3, &5, &7]), None);
        assert!(!order.is_selected(2));
        let duplicate = IdMemberOrder::new(1, [vec![0, 0]]).unwrap();
        assert!(matches!(duplicate.providers, IdProviders::Multiple(_)));
    }

    #[test]
    fn dense_provider_domains_and_replaced_roots() {
        let mut order =
            IdMemberOrder::new(4, [vec![0], vec![1, 1], vec![1], vec![2], vec![]]).unwrap();
        assert_eq!(order.first_unselected_provider(&2), Some(3));
        assert!(!order.is_selected(3));
        assert_eq!(order.select([&2]), Some(3));
        assert_eq!(order.select([&1]), Some(1));
        // A discarded definition may leave the same root unresolved.
        assert_eq!(order.first_unselected_provider(&1), Some(2));
        assert_eq!(order.select([&1]), Some(2));
        // Replacing roots can reconsider an earlier member, not past selections.
        assert_eq!(order.select([&0, &2]), Some(0));
        assert_eq!(order.select([&0, &1, &2, &3, &usize::MAX]), None);
        assert!(!order.is_selected(4));
        assert!(IdMemberOrder::new(0, [vec![0]]).is_err());
        assert!(IdMemberOrder::new(4, [vec![4]]).is_err());
        assert!(IdMemberOrder::new(usize::MAX, [vec![]]).is_err());
        let mut empty = IdMemberOrder::new(0, [vec![], vec![]]).unwrap();
        assert_eq!(empty.select([&0]), None);
    }

    #[test]
    fn member_order_survives_symbol_restarts_and_reconsiders_earlier_members() {
        let mut extraction =
            MemberOrder::<&str>::new([vec!["late"], vec!["claim"], vec!["claim"], vec!["start"]]);
        let mut state = SymbolState::<&str>::default();
        state.define("late");
        state.reference("start");
        assert_eq!(extraction.select(["start"].iter()), Some(3));
        // A discarded claim must not prevent trying the next provider.
        assert_eq!(extraction.select(["claim"].iter()), Some(1));
        assert_eq!(extraction.select(["claim"].iter()), Some(2));
        state.define("claim");
        state.reference("claim");
        assert!(state.references().contains("claim"));
        // Retiring generated definitions can expose a previously satisfied
        // root. Keep member selections while rebuilding live symbol presence.
        state.clear();
        assert!(!state.is_defined(&"late"));
        assert!(state.references().is_empty());
        assert_eq!(
            extraction.select(["start", "late", "claim"].iter()),
            Some(0)
        );
        assert_eq!(extraction.select(["start", "late", "claim"].iter()), None);
        assert!((0..4).all(|i| extraction.is_selected(i)));
    }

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
        for (seed, order) in
            (0..64u64).flat_map(|seed| [(seed, Order::Stack), (seed, Order::Reference)])
        {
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
                let (_, restarted) = extend(
                    IdState::new(1).unwrap(),
                    eager.iter().copied(),
                    roots.iter().map(|&root| (root, false)),
                    lookup,
                    |member, reason, _: &Frontier<'_>| load(member, reason, &mut restarted_order),
                    order,
                )
                .unwrap();
                let (_, continued) = extend(
                    state,
                    eager.iter().copied(),
                    roots.iter().map(|&root| (root, false)),
                    lookup,
                    |member, reason, _: &Frontier<'_>| load(member, reason, &mut continued_order),
                    order,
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
    fn pe_order_pulls_each_referenced_names_first_definer() {
        // Name 0 (`g`) is defined by member 10, the first library's; name 1
        // (`f2`) by member 11, which defines `g` too. lld-link pulls both, so
        // the duplicate is reported, whatever order the object lists them in.
        for roots in [[0, 1], [1, 0]] {
            let definer = |id: usize| [Some(10), Some(11)].get(id).copied().flatten();
            let mut loaded = Vec::new();
            let (pulled, _) = extend_ids_with_state(
                IdState::new(2).unwrap(),
                [],
                roots.map(|root| (root, false)),
                definer,
                |member, _: &usize, _: &Frontier<'_>| {
                    loaded.push(member);
                    Ok(Symbols {
                        defined: if member == 10 { vec![0] } else { vec![0, 1] },
                        undefined: Vec::new(),
                    })
                },
            )
            .unwrap();
            assert_eq!(pulled.len(), 2, "roots {roots:?}");
            assert_eq!(loaded, roots.map(|id| id + 10), "loads in reference order");
        }
    }

    #[test]
    fn pending_roots_pull_their_member_despite_a_later_definition() {
        // Name 0 was pending when its definer's archive was read; an object
        // after the archive defines it too. Name 1 was defined first.
        let mut loaded = Vec::new();
        extend_ids_with_state(
            IdState::new(2).unwrap(),
            [0, 1],
            [(0, true), (1, false)],
            |id| Some(id + 10),
            |member, _: &usize, _: &Frontier<'_>| {
                loaded.push(member);
                Ok(Symbols::<usize> {
                    defined: vec![member - 10],
                    undefined: Vec::new(),
                })
            },
        )
        .unwrap();
        assert_eq!(loaded, [10]);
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
                    [(2, false)],
                    |_| Some(0),
                    |_, _, _: &Frontier<'_>| -> Result<Symbols<usize>> { unreachable!() },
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
        let (_, continued) = extend_ids_with_state(
            state,
            [],
            [(0, false), (2, false)],
            lookup,
            |member, reason, _: &Frontier<'_>| load(member, reason, &mut continued_order),
        )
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

#[cfg(test)]
mod unique_provider_tests {

    use bald_archive_providers::IdMemberOrder;

    #[test]
    fn unique_index_matches_general_index_for_every_needed_subset() {
        let members = [vec![4, 0], vec![], vec![2], vec![1, 3]];
        for mask in 0..128 {
            let needed: Vec<_> = (0..7).filter(|id| mask & (1 << id) != 0).collect();
            let mut unique = IdMemberOrder::new_unique(7, &members).unwrap();
            let mut general = IdMemberOrder::new(7, &members).unwrap();
            loop {
                for id in 0..9 {
                    assert_eq!(
                        unique.first_unselected_provider(&id),
                        general.first_unselected_provider(&id)
                    );
                }
                let selected = unique.select(needed.iter().rev());
                assert_eq!(selected, general.select(&needed));
                for member in 0..members.len() {
                    assert_eq!(unique.is_selected(member), general.is_selected(member));
                }
                if selected.is_none() {
                    break;
                }
            }
        }
    }

    #[test]
    fn unique_index_checks_repeated_ids_and_domain() {
        assert!(IdMemberOrder::new_unique(2, [vec![0], vec![0]]).is_err());
        assert!(IdMemberOrder::new_unique(2, [vec![0, 0]]).is_err());
        assert!(IdMemberOrder::new_unique(2, [vec![2]]).is_err());
        let mut empty = IdMemberOrder::new_unique(0, [Vec::<usize>::new()]).unwrap();
        assert_eq!(empty.select([&0]), None);
    }
}

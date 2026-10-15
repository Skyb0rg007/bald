use anyhow::{Context, Result};
use bald_ragged_table::RaggedTable;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, hash_map::RandomState};
use std::hash::{BuildHasher, Hash};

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

/// Incremental symbol presence shared by extraction policies. References are
/// retained even after being defined: callers may transform them (for example,
/// for symbol wrapping) before testing definition presence.
pub struct SymbolState<K, S = RandomState> {
    pub defined: HashSet<K, S>,
    pub referenced: HashSet<K, S>,
}

impl<K: Eq + Hash, S: BuildHasher + Default> Default for SymbolState<K, S> {
    fn default() -> Self {
        Self::from_definitions(HashSet::with_hasher(S::default()))
    }
}

impl<K: Eq + Hash, S: BuildHasher + Default> SymbolState<K, S> {
    pub fn from_definitions(defined: HashSet<K, S>) -> Self {
        Self {
            defined,
            referenced: HashSet::with_hasher(S::default()),
        }
    }

    pub fn define(&mut self, name: K) {
        self.defined.insert(name);
    }

    pub fn add_definitions(&mut self, names: impl IntoIterator<Item = K>) {
        self.defined.extend(names);
    }

    /// Returns true only for the first reference, for reference-order queues.
    pub fn reference(&mut self, name: K) -> bool {
        self.referenced.insert(name)
    }

    pub fn is_defined(&self, name: &K) -> bool {
        self.defined.contains(name)
    }

    pub fn references(&self) -> &HashSet<K, S> {
        &self.referenced
    }

    /// Rebuild live symbol presence after retiring generated objects. This does
    /// not reset archive selections: previously extracted members stay loaded.
    pub fn clear(&mut self) {
        self.defined.clear();
        self.referenced.clear();
    }
}

/// Selection policy for formats that pull the earliest eligible member across
/// all unresolved names, rather than walking a reference-order queue.
/// Member IDs are positions in the supplied input sequence. Multiple providers
/// are retained because an earlier claim can be discarded by format-specific
/// rules (such as COMDAT selection) without satisfying the reference.
pub struct MemberOrder<K, S = RandomState> {
    by_name: HashMap<K, usize, S>,
    pub order: IdMemberOrder,
}

impl<K: Eq + Hash, S: BuildHasher + Default> MemberOrder<K, S> {
    pub fn new<I, D>(members: I) -> Self
    where
        I: IntoIterator<Item = D>,
        D: IntoIterator<Item = K>,
    {
        let mut by_name = HashMap::with_hasher(S::default());
        let mut counts = Vec::<usize>::new();
        let mut claims = Vec::new();
        let mut selected = Vec::new();
        for definitions in members {
            let index = selected.len();
            selected.push(false);
            for name in definitions {
                let row = *by_name.entry(name).or_insert_with(|| {
                    let row = counts.len();
                    counts.push(0);
                    row
                });
                counts[row] += 1;
                claims.push((row, index));
            }
        }
        Self {
            by_name,
            order: IdMemberOrder::from_claims(counts, claims, selected),
        }
    }

    /// Select one member, then let the caller update live symbols before the
    /// next selection. Roots may be replaced between calls (e.g. after LTO);
    /// selection order never depends on their iteration order.
    pub fn select<'a>(&mut self, needed: impl IntoIterator<Item = &'a K>) -> Option<usize>
    where
        K: 'a,
    {
        self.order
            .select(needed.into_iter().filter_map(|name| self.by_name.get(name)))
    }

    /// Inspect the ordered winner without selecting it. Format-specific callers
    /// can price or classify a possible extraction without skipping an earlier
    /// provider of a different kind.
    pub fn first_unselected_provider(&self, name: &K) -> Option<usize> {
        self.order
            .first_unselected_provider(self.by_name.get(name)?)
    }

    pub fn is_selected(&self, index: usize) -> bool {
        self.order.is_selected(index)
    }
}

pub enum IdProviders {
    // Most native providers have one definition. Reuse the domain array and
    // avoid an offset table plus a second member array for that common case.
    Single(Vec<usize>),
    Multiple(RaggedTable<usize>),
}

/// The same member-order policy for callers that already intern symbol names.
/// Provider rows are indexed directly by ID. Later symbols outside the initial
/// domain have no providers; selection still survives live-symbol restarts.
pub struct IdMemberOrder {
    pub providers: IdProviders,
    selected: Vec<bool>,
}

impl IdMemberOrder {
    /// Build a checked single-provider index when the caller has already
    /// established globally unique provider IDs. This avoids a counting pass
    /// and a second member traversal; duplicate or out-of-domain IDs fail.
    pub fn new_unique<D>(symbol_count: usize, members: impl AsRef<[D]>) -> Result<Self>
    where
        D: AsRef<[usize]>,
    {
        let members = members.as_ref();
        let mut providers = Vec::<usize>::new();
        providers.try_reserve_exact(symbol_count)?;
        providers.resize(symbol_count, usize::MAX);
        for (member, definitions) in members.iter().enumerate() {
            for &id in definitions.as_ref() {
                let slot = providers
                    .get_mut(id)
                    .context("archive symbol ID outside initial domain")?;
                anyhow::ensure!(
                    *slot == usize::MAX,
                    "duplicate archive symbol ID in unique index"
                );
                *slot = member;
            }
        }
        Ok(Self {
            providers: IdProviders::Single(providers),
            selected: vec![false; members.len()],
        })
    }

    pub fn new<D>(symbol_count: usize, members: impl AsRef<[D]>) -> Result<Self>
    where
        D: AsRef<[usize]>,
    {
        let members = members.as_ref();
        let mut counts = Vec::<usize>::new();
        counts.try_reserve_exact(symbol_count)?;
        counts.resize(symbol_count, 0);
        for definitions in members {
            for &id in definitions.as_ref() {
                *counts
                    .get_mut(id)
                    .context("archive symbol ID outside initial domain")? += 1;
            }
        }
        if counts.iter().all(|&count| count <= 1) {
            counts.fill(usize::MAX);
            for (member, definitions) in members.iter().enumerate() {
                for &id in definitions.as_ref() {
                    counts[id] = member;
                }
            }
            return Ok(Self {
                providers: IdProviders::Single(counts),
                selected: vec![false; members.len()],
            });
        }
        // Revisit the caller's compact member lists, avoiding another full
        // (symbol, member) claim array just to transpose already-interned IDs.
        let mut providers = RaggedTable::filled(counts.iter().copied(), 0);
        counts.fill(0);
        for (member, definitions) in members.iter().enumerate() {
            for &id in definitions.as_ref() {
                providers[id][counts[id]] = member;
                counts[id] += 1;
            }
        }
        Ok(Self {
            providers: IdProviders::Multiple(providers),
            selected: vec![false; members.len()],
        })
    }

    fn from_claims(
        mut counts: Vec<usize>,
        claims: Vec<(usize, usize)>,
        selected: Vec<bool>,
    ) -> Self {
        // Transpose member claims into one provider allocation. Preserve the
        // original member order, including duplicate and discarded claims.
        let mut providers = RaggedTable::filled(counts.iter().copied(), 0);
        counts.fill(0);
        for (row, member) in claims {
            providers[row][counts[row]] = member;
            counts[row] += 1;
        }
        Self {
            providers: IdProviders::Multiple(providers),
            selected,
        }
    }

    pub fn select<'a>(&mut self, needed: impl IntoIterator<Item = &'a usize>) -> Option<usize> {
        let index = needed
            .into_iter()
            .filter_map(|id| self.first_unselected_provider(id))
            .min()?;
        self.selected[index] = true;
        Some(index)
    }

    /// Select a member the caller chose itself, unless it is already selected.
    pub fn select_member(&mut self, index: usize) -> bool {
        !std::mem::replace(&mut self.selected[index], true)
    }

    /// Make a selected member available again.
    pub fn deselect(&mut self, index: usize) {
        self.selected[index] = false;
    }

    pub fn first_unselected_provider(&self, id: &usize) -> Option<usize> {
        match &self.providers {
            IdProviders::Single(providers) => {
                let &index = providers.get(*id)?;
                (index != usize::MAX && !self.selected[index]).then_some(index)
            }
            IdProviders::Multiple(providers) => providers
                .get(*id)?
                .iter()
                .copied()
                .find(|&index| !self.selected[index]),
        }
    }

    pub fn is_selected(&self, index: usize) -> bool {
        self.selected[index]
    }
}

/// `IdMemberOrder::select` for a caller whose ID set only gains new IDs and
/// loses defined ones between selections. Each entry is a provider no later
/// than its ID's first unselected one; entries for IDs that left the set or
/// whose provider was selected are retired lazily, so a selection costs only
/// the entries it retires rather than a scan of every ID.
#[derive(Default)]
pub struct IdProviderQueue {
    heap: BinaryHeap<Reverse<(usize, usize)>>,
    // Entries left by the last rebuild; retired entries below the top can
    // otherwise accumulate and slow every push.
    live: usize,
    exact: bool,
}

impl IdProviderQueue {
    /// Whether every ID added since the last rebuild was pushed, and no member
    /// was deselected: a deselected member can precede an ID's queued entry.
    pub fn exact(&self) -> bool {
        self.exact
    }

    pub fn invalidate(&mut self) {
        self.exact = false;
    }

    pub fn rebuild<'a>(&mut self, order: &IdMemberOrder, ids: impl IntoIterator<Item = &'a usize>) {
        let mut entries = std::mem::take(&mut self.heap).into_vec();
        entries.clear();
        entries.extend(
            ids.into_iter()
                .filter_map(|&id| Some(Reverse((order.first_unselected_provider(&id)?, id)))),
        );
        self.live = entries.len();
        self.heap = BinaryHeap::from(entries);
        self.exact = true;
    }

    /// Queue an ID newly added to the caller's set.
    pub fn push(&mut self, order: &IdMemberOrder, id: usize) {
        if let Some(member) = order.first_unselected_provider(&id) {
            self.heap.push(Reverse((member, id)));
        }
    }

    /// Drop the entries of IDs that left the set and advance those whose
    /// provider was selected, once they outnumber the entries kept last time.
    fn compact(&mut self, order: &IdMemberOrder, contains: &impl Fn(usize) -> bool) {
        if self.heap.len() <= 2 * self.live + 16 {
            return;
        }
        let mut entries = std::mem::take(&mut self.heap).into_vec();
        entries.retain_mut(|Reverse((member, id))| {
            if !contains(*id) {
                return false;
            }
            if order.is_selected(*member) {
                let Some(next) = order.first_unselected_provider(id) else {
                    return false;
                };
                *member = next;
            }
            true
        });
        self.live = entries.len();
        self.heap = BinaryHeap::from(entries);
    }

    /// Select the earliest unselected provider of any ID still in the set.
    pub fn select(
        &mut self,
        order: &mut IdMemberOrder,
        contains: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        debug_assert!(self.exact, "provider queue needs a rebuild");
        self.compact(order, &contains);
        while let Some(Reverse((member, id))) = self.heap.pop() {
            if contains(id) {
                let selected = order.select_member(member);
                // Queue the ID's next provider: the member's definition may
                // be discarded and leave the ID unresolved.
                self.push(order, id);
                if selected {
                    return Some(member);
                }
            }
        }
        None
    }

    /// Up to `limit` of the earliest distinct unselected providers of IDs still
    /// in the set, in member order, leaving out members `skip` accepts.
    pub fn earliest(
        &mut self,
        order: &IdMemberOrder,
        contains: impl Fn(usize) -> bool,
        skip: impl Fn(usize) -> bool,
        limit: usize,
    ) -> Vec<usize> {
        self.compact(order, &contains);
        let mut members = Vec::new();
        let mut kept = Vec::new();
        while members.len() < limit
            && let Some(Reverse((member, id))) = self.heap.pop()
        {
            if !contains(id) {
                continue;
            }
            if order.is_selected(member) {
                self.push(order, id);
                continue;
            }
            kept.push(Reverse((member, id)));
            if members.last() != Some(&member) && !skip(member) {
                members.push(member);
            }
        }
        self.heap.extend(kept);
        members
    }
}

#[cfg(test)]
mod tests {
    use super::{IdMemberOrder, IdProviderQueue};
    use std::collections::HashSet;

    /// The queue picks what a scan of every needed ID picks while IDs come and
    /// go, members are forced or returned, and selections leave IDs needed.
    #[test]
    fn queue_matches_full_scan() {
        let mut seed = 0x9e37_79b9_u64;
        let mut next = move |bound: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % bound
        };
        for _ in 0..300 {
            let ids = 1 + next(40);
            let members: Vec<Vec<usize>> = (0..1 + next(20))
                .map(|_| (0..next(6)).map(|_| next(ids)).collect())
                .collect();
            let mut scan = IdMemberOrder::new(ids, &members).unwrap();
            let mut queued = IdMemberOrder::new(ids, &members).unwrap();
            let mut needed = HashSet::new();
            let mut queue = IdProviderQueue::default();
            queue.rebuild(&queued, &needed);
            for _ in 0..400 {
                // Removals leave retired entries behind for compaction.
                match next(40) {
                    0..=15 => {
                        let id = next(ids);
                        if needed.insert(id) {
                            queue.push(&queued, id);
                        }
                    }
                    16..=27 => _ = needed.remove(&next(ids)),
                    28..=30 => {
                        let member = next(members.len());
                        assert_eq!(scan.select_member(member), queued.select_member(member));
                    }
                    31 => {
                        let member = next(members.len());
                        scan.deselect(member);
                        queued.deselect(member);
                        queue.rebuild(&queued, &needed);
                    }
                    32..=35 => {
                        let limit = 1 + next(3);
                        let mut expected: Vec<_> = (needed.iter())
                            .filter_map(|id| scan.first_unselected_provider(id))
                            .filter(|member| member % 3 != 1)
                            .collect();
                        expected.sort_unstable();
                        expected.dedup();
                        expected.truncate(limit);
                        let contains = |id| needed.contains(&id);
                        let earliest = queue.earliest(&queued, contains, |m| m % 3 == 1, limit);
                        assert_eq!(earliest, expected);
                    }
                    _ => {
                        let selected = queue.select(&mut queued, |id| needed.contains(&id));
                        assert_eq!(selected, scan.select(&needed));
                    }
                }
            }
        }
    }
}

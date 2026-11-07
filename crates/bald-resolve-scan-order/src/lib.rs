//! GNU ld's archive scan order, which decides which of several providers a
//! reference extracts.

use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

/// Each input's `Origin::rank` and the first input of its archive.
pub struct ScanOrder {
    rank: Vec<u32>,
    /// Only repeated archives and post-plugin rescans need this side table.
    read_until: Option<Vec<u32>>,
    explicit_groups: Vec<u64>,
    /// A member's references find its own archive's members first, wherever
    /// they sit in it: GNU ld rescans an archive until it extracts nothing.
    start: Vec<u32>,
    /// Choose as lld does instead: every provider in command-line order,
    /// none passed for good, as an archive's lazy symbols stay in lld's
    /// symbol table.
    lld: bool,
    /// An archive member's real definition never upgrades a common symbol:
    /// lld without `--fortran-common`.
    keeps_commons: bool,
    skip_backward: bool,
    /// Only a shared library's references do not extract backward.
    skip_backward_from_dsos: bool,
}

impl ScanOrder {
    pub fn new<'link, T: ExtractionInput<'link>>(files: &[T]) -> Self {
        let mut rank: Vec<u32> = files.iter().map(T::rank).collect();
        if rank.iter().all(|&rank| rank == 0) {
            // Nothing ranked the inputs: each stands at its own position.
            for (index, rank) in rank.iter_mut().enumerate() {
                *rank = 2 * index as u32 + 2;
            }
        } else {
            derive_unknown_ranks(&mut rank);
        }
        let mut start = Vec::with_capacity(files.len());
        let mut previous: Option<(&str, u32)> = None;
        for (index, file) in files.iter().enumerate() {
            let archive = match file.extraction_view() {
                ExtractionView::Summary { name, lazy: true, .. } => {
                    name.get(..file.archive_name_len() as usize).filter(|archive| !archive.is_empty())
                }
                ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => None,
            };
            let archive = archive.map(|archive| (archive, rank[index]));
            match (archive, previous) {
                (Some(this), Some(last)) if this == last => start.push(start[index - 1]),
                _ => start.push(index as u32),
            }
            previous = archive;
        }
        let mut explicit_groups = Vec::new();
        for (index, file) in files.iter().enumerate() {
            if file.grouped() {
                explicit_groups.resize(files.len().div_ceil(64), 0);
                explicit_groups[index / 64] |= 1 << (index % 64);
            }
        }
        let read_until =
            files.iter().any(|file| file.read_until() > file.rank()).then(|| files.iter().map(T::read_until).collect());
        Self {
            read_until,
            explicit_groups,
            rank,
            start,
            lld: false,
            keeps_commons: false,
            skip_backward: false,
            skip_backward_from_dsos: false,
        }
    }

    /// No archive member upgrades a common symbol, as in lld by default.
    pub fn skip_backward(&mut self) {
        self.skip_backward = true;
    }

    pub fn blocks(&self, provider: usize, referrer: usize) -> bool {
        // LLD fetches a lazy member for any reference, before or after it.
        self.skip_backward && !self.lld && self.common_backward(provider, referrer)
    }

    /// GNU ld leaves a shared library's references that may stay undefined
    /// to the loader rather than extract an archive member it has passed.
    pub fn skip_backward_from_dsos(&mut self) {
        self.skip_backward_from_dsos = true;
    }

    /// [`Self::blocks`] for a reference from the shared library `referrer`.
    pub fn blocks_from_dso(&self, provider: usize, referrer: usize) -> bool {
        (self.skip_backward || self.skip_backward_from_dsos)
            && self.backward(provider, referrer)
            && !self.rescanned_at_end(provider)
    }

    pub fn keep_commons(&mut self) {
        self.keeps_commons = true;
    }

    /// Whether an archive member's real definition may upgrade a common.
    #[inline]
    pub fn upgrades_commons(&self) -> bool {
        !self.keeps_commons
    }

    /// Choose providers as lld does (the ld.lld driver): the first on the
    /// command line.
    pub fn choose_as_lld(&mut self) {
        self.lld = true;
    }

    /// Whether GNU ld has passed `provider`'s archive for good when it reads
    /// `referrer`, so that only lld would extract it for that reference.
    #[inline]
    pub fn is_lld(&self) -> bool {
        self.lld
    }

    /// Original command position survives raw/member table repacking.
    pub fn precedes(&self, first: usize, second: usize) -> bool {
        (self.rank[first], first) < (self.rank[second], second)
    }

    /// A plugin schedules this archive after every original input was read.
    pub fn rescanned_at_end(&self, provider: usize) -> bool {
        self.read_until.as_ref().is_some_and(|until| until[provider] == u32::MAX)
    }

    pub fn common_backward(&self, provider: usize, referrer: usize) -> bool {
        if self.lld {
            provider < referrer
        } else {
            self.backward(provider, referrer)
                && self.read_until.as_ref().is_none_or(|until| until[provider] <= self.rank[referrer])
        }
    }

    /// Expression reads at the input boundary may revisit archives only
    /// when a plugin scheduled them for its final rescan.
    pub fn expression_backward(&self, provider: usize, boundary: usize) -> bool {
        if self.lld {
            return false;
        }
        if boundary < self.rank.len() {
            return self.common_backward(provider, boundary);
        }
        self.read_until.as_ref().is_none_or(|until| until[provider] != u32::MAX)
    }

    pub fn backward(&self, provider: usize, referrer: usize) -> bool {
        !self.lld && self.rank[provider] < self.rank[referrer]
    }

    /// Where `input` comes in GNU ld's scan for a reference from `referrer`:
    /// first `referrer`'s own archive and what follows it in its group, then
    /// the rest of the group, then later inputs. What it has passed for good
    /// comes last, where only lld looks.
    #[inline]
    pub fn key(&self, input: usize, referrer: usize) -> (u8, usize) {
        // Final expression reads in lld occur after the last input. LLD
        // uses command-line order and never needs the referrer's rank.
        if self.lld {
            return (0, input);
        }
        let (rank, from) = (self.rank[input], self.rank[referrer]);
        let class = if rank == from {
            if input >= referrer || self.start[input] == self.start[referrer] { 0 } else { 1 }
        } else if rank > from {
            2
        } else {
            3
        };
        (class, input)
    }

    /// Whether GNU ld's scan visits `input`'s archive more than once: its
    /// group's rank is that of an input outside the archive.
    pub fn has_explicit_groups(&self) -> bool {
        !self.explicit_groups.is_empty()
    }
    pub fn grouped(&self, input: usize) -> bool {
        if self.explicit_groups.get(input / 64).is_some_and(|bits| bits & (1 << (input % 64)) != 0) {
            return true;
        }
        let (start, rank) = (self.start[input], self.rank[input]);
        let end = (input..self.rank.len()).find(|&next| self.start[next] != start);
        (start > 0 && self.rank[start as usize - 1] == rank) || end.is_some_and(|end| self.rank[end] == rank)
    }

    /// Whether group-rescan bookkeeping might be needed. Monotone ranks
    /// shared only by members of one archive cannot revisit another archive.
    /// Nonmonotone ranks conservatively retain the full tracker.
    pub fn needs_group_tracking(&self) -> bool {
        self.rank
            .windows(2)
            .zip(self.start.windows(2))
            .any(|(rank, start)| rank[1] < rank[0] || (rank[1] == rank[0] && start[1] != start[0]))
    }

    /// How many inputs there are.
    pub fn inputs(&self) -> usize {
        self.rank.len()
    }

    /// The first input of `input`'s archive.
    #[inline]
    pub fn archive_start(&self, input: usize) -> usize {
        self.start[input] as usize
    }

    /// When GNU ld's scan reads `input`, an object or shared library: its
    /// group's first pass.
    #[inline]
    pub fn read(&self, input: usize) -> Visit {
        Visit { rank: self.rank[input], pass: 0, archive: self.start[input] }
    }

    /// A script boundary, including the closing edge of a group and end of input.
    pub fn boundary(&self, input: usize, group: Option<usize>) -> Visit {
        if let Some(group) = group.filter(|&group| group < self.inputs()) {
            Visit { rank: self.rank[group], pass: 0, archive: input as u32 }
        } else if input < self.inputs() {
            self.read(input)
        } else {
            Visit { rank: u32::MAX, pass: u32::MAX, archive: u32::MAX }
        }
    }

    /// When GNU ld's scan, at `from`, next visits `input`'s archive: in
    /// this pass of the group if the archive is at or after the one
    /// scanned, in the next if before it. One it has passed for good only
    /// lld extracts, at once.
    #[inline]
    pub fn next_visit(&self, input: usize, from: Visit) -> Visit {
        let (rank, archive) = (self.rank[input], self.start[input]);
        match rank.cmp(&from.rank) {
            std::cmp::Ordering::Greater => Visit { rank, pass: 0, archive },
            std::cmp::Ordering::Equal => Visit { rank, pass: from.pass + u32::from(archive < from.archive), archive },
            std::cmp::Ordering::Less => from,
        }
    }

    /// When GNU ld's scan, having extracted `extracted` in sweep `sweep` of
    /// the visit `from`, takes up a reference it made to `input`: a member
    /// of the same archive before `extracted` waits for the next sweep of
    /// the archive's map, as GNU ld walks it again until nothing changes.
    #[inline]
    pub fn next_sweep(&self, input: usize, (from, sweep): (Visit, u32), extracted: usize) -> (Visit, u32) {
        let next = self.next_visit(input, from);
        let sweep = if next == from { sweep + u32::from(input < extracted) } else { 0 };
        (next, sweep)
    }
}

/// A point in GNU ld's scan: one archive's (or input's) visit, in a pass
/// over its group. Later visits compare greater.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Visit {
    rank: u32,
    pass: u32,
    archive: u32,
}

impl Visit {
    /// Keep the input's position while publishing it on a later group pass.
    pub fn with_group_pass(self, pass: u32) -> Self {
        Self { pass, ..self }
    }
    pub fn next_group_pass(self) -> Self {
        Self { pass: self.pass + 1, ..self }
    }
    /// The group rank and its pass number.
    pub fn group_pass(self) -> (u32, u32) {
        (self.rank, self.pass)
    }

    /// This visit's `sweep` of its archive's map as one number, which
    /// orders as the two do.
    #[inline]
    pub fn sweep_key(self, sweep: u32) -> u128 {
        (u128::from(self.rank) << 96)
            | (u128::from(self.pass) << 64)
            | (u128::from(self.archive) << 32)
            | u128::from(sweep)
    }

    /// Recover every visit field and sweep from their exact ordering key.
    #[inline]
    pub fn from_sweep_key(key: u128) -> (Self, u32) {
        (Self { rank: (key >> 96) as u32, pass: (key >> 64) as u32, archive: (key >> 32) as u32 }, key as u32)
    }
}

/// Rank the inputs expansion could not (shared libraries, LTO objects)
/// after their neighbours: within a group when both neighbours share its
/// rank, otherwise between them.
fn derive_unknown_ranks(rank: &mut [u32]) {
    let mut next = vec![None; rank.len()];
    let mut known = None;
    for index in (0..rank.len()).rev() {
        next[index] = known;
        if rank[index] != 0 {
            known = Some(rank[index]);
        }
    }
    let mut previous = None;
    for (index, rank) in rank.iter_mut().enumerate() {
        if *rank != 0 {
            previous = Some(*rank);
        } else if previous.is_some() && previous == next[index] {
            *rank = previous.unwrap_or_default();
        } else {
            *rank = previous.unwrap_or_default() + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_archive_frontier_allows_regular_rescan_without_opening_other_archives() {
        let mut order = ScanOrder {
            rank: vec![2, 4, 6],
            read_until: Some(vec![2, u32::MAX, 6]),
            explicit_groups: Vec::new(),
            start: vec![0, 1, 2],
            lld: false,
            keeps_commons: false,
            skip_backward: true,
            skip_backward_from_dsos: false,
        };
        assert!(order.backward(1, 2), "physical input positions remain unchanged");
        assert!(!order.blocks(1, 2), "the plugin reopens this archive at end of input");
        assert!(order.blocks(0, 2), "an earlier unrescanned archive stays closed");
        assert!(order.rescanned_at_end(1));
        assert!(!order.rescanned_at_end(0));
        assert!(!order.blocks_from_dso(1, 2), "the plugin also revisits shared-library references");
        assert!(order.blocks_from_dso(0, 2));
        order.skip_backward = false;
        order.skip_backward_from_dsos = true;
        assert!(!order.blocks_from_dso(1, 2), "shared-output undefined policy must not close the plugin frontier");
        assert!(order.blocks_from_dso(0, 2), "ordinary shared-output backward references stay blocked");
    }

    #[test]
    fn a_group_revisits_its_earlier_archives_in_the_next_pass() {
        // An object, then a group of two archives of two members each.
        let order = ScanOrder {
            read_until: None,
            explicit_groups: Vec::new(),
            rank: vec![2, 4, 4, 4, 4],
            start: vec![0, 1, 1, 3, 3],
            lld: false,
            keeps_commons: false,
            skip_backward: false,
            skip_backward_from_dsos: false,
        };
        let object = order.read(0);
        let first = order.next_visit(1, object);
        assert_eq!(order.next_visit(2, first), first);
        let second = order.next_visit(4, first);
        assert!(first < second);
        let again = order.next_visit(2, second);
        assert!(second < again && again.pass == 1);
        // Nothing GNU ld passed for good is visited again.
        assert_eq!(order.next_visit(0, again), again);
        assert!(order.grouped(2) && order.grouped(3) && !order.grouped(0));
        assert!(order.needs_group_tracking());
    }

    #[test]
    fn common_upgrades_revisit_only_archives_read_after_the_common() {
        let mut order = ScanOrder {
            read_until: None,
            explicit_groups: Vec::new(),
            rank: vec![2, 4],
            start: vec![0, 1],
            lld: false,
            keeps_commons: false,
            skip_backward: false,
            skip_backward_from_dsos: false,
        };
        assert!(order.common_backward(0, 1));
        order.read_until = Some(vec![4, 4]);
        assert!(order.common_backward(0, 1));
        order.read_until = Some(vec![u32::MAX, 4]);
        assert!(!order.common_backward(0, 1));
        order.choose_as_lld();
        assert!(order.common_backward(0, 1));
    }

    #[test]
    fn a_reference_to_an_earlier_member_waits_for_the_next_sweep() {
        // An object, then an archive of three members.
        let order = ScanOrder {
            read_until: None,
            explicit_groups: Vec::new(),
            rank: vec![2, 4, 4, 4],
            start: vec![0, 1, 1, 1],
            lld: false,
            keeps_commons: false,
            skip_backward: false,
            skip_backward_from_dsos: false,
        };
        let visit = order.next_visit(2, order.read(0));
        assert_eq!(order.next_sweep(3, (visit, 0), 2), (visit, 0));
        assert_eq!(order.next_sweep(1, (visit, 0), 2), (visit, 1));
        // One visit takes up every reference.
        assert!(!order.grouped(2));
        assert!(!order.needs_group_tracking());
        let mut explicit = order;
        explicit.explicit_groups = vec![0b1110];
        assert!(explicit.grouped(2) && !explicit.grouped(0));
        assert!(explicit.has_explicit_groups());
        assert_eq!(visit.next_group_pass().group_pass(), (4, 1));
    }

    #[test]
    fn unknown_ranks_join_their_group_or_fall_between_inputs() {
        let mut rank = [0, 2, 0, 4, 0, 4, 0];
        derive_unknown_ranks(&mut rank);
        assert_eq!(rank, [1, 2, 3, 4, 4, 4, 5]);
    }
}

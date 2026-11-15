//! Sets of address ranges a re-placing patch looks addresses up in.

/// Address ranges, for quick lookups.
pub struct Spans(Vec<(u64, u64)>);

impl Spans {
    /// Nonempty half-open ranges (start, size).
    pub fn new(ranges: impl IntoIterator<Item = (u64, u64)>) -> Self {
        let mut spans: Vec<(u64, u64)> = (ranges.into_iter())
            .filter(|&(_, size)| size != 0)
            .map(|(start, size)| (start, start.saturating_add(size)))
            .collect();
        spans.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(spans.len());
        for (start, end) in spans {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self(merged)
    }

    pub fn contains(&self, address: u64) -> bool {
        let after = self.0.partition_point(|&(start, _)| start <= address);
        after > 0 && address < self.0[after - 1].1
    }
}

/// Ranges (start, size) taken one at a time and asked, as they come,
/// whether one meets another: with many objects laid out again there are
/// too many to look through for each section.
#[derive(Default)]
pub struct Taken {
    all: Vec<(u64, u64)>,
    /// Start to end of the ranges that have a size, those whose insides
    /// meet made one.
    spans: std::collections::BTreeMap<u64, u64>,
    /// Where the ranges of no size are.
    points: std::collections::BTreeSet<u64>,
}

impl Taken {
    pub fn push(&mut self, (start, size): (u64, u64)) {
        self.all.push((start, size));
        if size == 0 {
            self.points.insert(start);
            return;
        }
        let (mut start, mut end) = (start, start.saturating_add(size));
        while let Some((&from, &to)) = self.spans.range(..end).next_back().filter(|&(_, &to)| start < to) {
            self.spans.remove(&from);
            (start, end) = (start.min(from), end.max(to));
        }
        self.spans.insert(start, end);
    }

    /// Whether a range taken has `start < at + len && at < start + size`.
    pub fn meets(&self, start: u64, size: u64) -> bool {
        let end = start.saturating_add(size);
        self.spans.range(..end).next_back().is_some_and(|(_, &to)| start < to)
            || size > 1 && self.points.range(start + 1..end).next().is_some()
    }

    /// Tells whether one range taken holds the whole of (start, size).
    pub fn holds(mut self) -> impl Fn(u64, u64) -> bool {
        self.all.sort_unstable();
        let mut most = 0;
        let ends: Vec<(u64, u64)> = (self.all.iter())
            .map(|&(at, len)| {
                most = most.max(at.saturating_add(len));
                (at, most)
            })
            .collect();
        move |start, size| {
            let after = ends.partition_point(|&(at, _)| at <= start);
            after > 0 && start.saturating_add(size) <= ends[after - 1].1
        }
    }
}

/// Tells whether one of `ranges` (start, size) holds the whole of a range
/// asked about: an object of thousands of sections asks for each of them.
pub fn holding(ranges: impl Iterator<Item = (u64, u64)>) -> impl Fn(u64, u64) -> bool {
    Taken { all: ranges.collect(), ..Taken::default() }.holds()
}

/// The places an object's sections had that nothing outside it knows:
/// what it has now goes there again, where it fits, before a patch
/// segment's unused room is taken for it.
#[derive(Default)]
pub struct Own(Vec<std::collections::BTreeSet<(u64, u64)>>);

impl Own {
    /// A place of a `kind`: only sections that ask for the kind go there.
    pub fn give(&mut self, kind: usize, start: u64, size: u64) {
        if self.0.len() <= kind {
            self.0.resize(kind + 1, std::collections::BTreeSet::new());
        }
        self.0[kind].insert((size, start));
    }

    /// A place for `size` bytes at `align` among the kinds, the first asked
    /// first: the smallest that has room, which is one of just that size
    /// while there is one. (An object of Rust's has hundreds of exception
    /// tables of a hundred bytes: the first place with room, of the first
    /// few, left those few in slivers, and the tables took new room in
    /// every patch until a segment was full.)
    pub fn take(&mut self, kinds: &[usize], size: u64, align: u64) -> Option<u64> {
        let align = align.max(1);
        for &kind in kinds {
            let Some(places) = self.0.get_mut(kind) else {
                continue;
            };
            let fit = |&&(room, start): &&(u64, u64)| start.div_ceil(align) * align - start + size <= room;
            // Few are passed over: one of another alignment's leavings.
            let Some(&(room, start)) = places.range((size, 0)..).take(64).find(fit) else {
                continue;
            };
            places.remove(&(room, start));
            let at = start.div_ceil(align) * align;
            // What is left after it serves another; a few bytes serve none.
            let left = start + room - (at + size);
            if left >= 16 {
                places.insert((left, at + size));
            }
            return Some(at);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{Own, Taken};

    #[test]
    fn a_section_goes_where_one_of_its_size_was() {
        let mut own = Own::default();
        [(0x100, 0x20), (0x200, 0x40), (0x300, 0x18)].iter().for_each(|&(start, size)| own.give(1, start, size));
        own.give(0, 0x1000, 0x80);
        assert_eq!(own.take(&[1], 0x40, 16), Some(0x200));
        // The smallest with room, and what is left of it if that is much.
        assert_eq!(own.take(&[1], 0x10, 16), Some(0x300));
        assert_eq!(own.take(&[1], 0x10, 16), Some(0x100));
        assert_eq!(own.take(&[1], 0x10, 32), None);
        assert_eq!(own.take(&[1], 0x10, 16), Some(0x110));
        assert_eq!(own.take(&[1], 0x18, 32), None);
        assert_eq!(own.take(&[1, 0], 0x18, 32), Some(0x1000));
        assert_eq!(own.take(&[0], 0x68, 8), Some(0x1018));
        assert_eq!(own.take(&[0], 1, 1), None);
        assert_eq!(own.take(&[2], 1, 1), None);
    }

    /// The answers are those of looking through every range.
    #[test]
    fn taken_ranges_answer_as_a_list_does() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |bound: u64| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % bound
        };
        for _ in 0..200 {
            let mut taken = Taken::default();
            let mut list: Vec<(u64, u64)> = Vec::new();
            for _ in 0..40 {
                let (start, size) = (next(120), next(9));
                let meets = list.iter().any(|&(at, len)| start < at + len && at < start + size);
                assert_eq!(taken.meets(start, size), meets, "{list:?} {start} {size}");
                if next(2) == 0 {
                    taken.push((start, size));
                    list.push((start, size));
                }
            }
            let holds = taken.holds();
            for _ in 0..40 {
                let (start, size) = (next(120), next(9));
                let held = list.iter().any(|&(at, len)| at <= start && start + size <= at + len);
                assert_eq!(holds(start, size), held, "{list:?} {start} {size}");
            }
        }
    }
}

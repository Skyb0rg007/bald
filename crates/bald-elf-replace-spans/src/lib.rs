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

#[cfg(test)]
mod tests {
    use super::Taken;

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

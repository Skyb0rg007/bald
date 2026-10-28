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

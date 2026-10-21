//! Ordered frontier lookup without materializing an entire dependency group.
use crate::base::{Base, Branch};
use crate::{Id, Node, Tree, empty, prefix};
use std::sync::Arc;

#[derive(Clone, Copy)]
struct Span {
    low: u128,
    high: u128,
}
impl Tree<'_> {
    /// The first current row at or above `low`, including u128::MAX.
    /// Unrequested base pages and unrelated later overlay values stay unopened.
    pub fn first_at_or_after(&self, mut low: u128) -> Option<Option<(u128, Arc<[u8]>)>> {
        let (base, delta) = self.roots()?;
        loop {
            let candidate = self.first_base(base, low, None, None, 0)?;
            let query = Span {
                low,
                high: candidate.as_ref().map_or(u128::MAX, |row| row.0),
            };
            if let Some((key, value)) = self.first_delta(
                delta,
                query,
                Span {
                    low: 0,
                    high: u128::MAX,
                },
                None,
            )? {
                return Some(Some((key, self.load(value)?)));
            }
            let Some((key, value)) = candidate else {
                return Some(None);
            };
            match self.leaf(delta, key)? {
                None => return Some(Some((key, value))),
                Some(Some(value)) => return Some(Some((key, self.load(value)?))),
                Some(None) => match key.checked_add(1) {
                    Some(next) => low = next,
                    None => return Some(None),
                },
            }
        }
    }
    fn first_base(
        &self,
        root: Id,
        low: u128,
        lower: Option<u128>,
        upper: Option<u128>,
        depth: u16,
    ) -> Option<Option<(u128, Arc<[u8]>)>> {
        if root == empty() {
            return Some(None);
        }
        if depth > 128 {
            return None;
        }
        let bytes = self.load(root)?;
        if bytes.first() == Some(&6) {
            let index = crate::pages::Index::new(&bytes)?;
            let entry = crate::pages::Index::entry;
            if lower.is_some_and(|v| entry(index.0.first().expect("nonempty index")).0 < v)
                || upper.is_some_and(|v| entry(index.0.last().expect("nonempty index")).1 >= v)
            {
                return None;
            }
            let start = index.0.partition_point(|row| entry(row).1 < low);
            for row in &index.0[start..] {
                let (first, last, child) = entry(row);
                let found = self.first_base(
                    child,
                    low.max(first),
                    Some(first),
                    last.checked_add(1),
                    depth + 1,
                )?;
                if found.is_some() {
                    return Some(found);
                }
            }
            return Some(None);
        }
        if bytes.first() == Some(&1) {
            let base = Base::new(&bytes)?;
            let at = base.rows.partition_point(|row| Base::key(row) < low);
            let Some(row) = base.rows.get(at) else {
                return Some(None);
            };
            let key = Base::key(row);
            if lower.is_some_and(|v| key < v) || upper.is_some_and(|v| key >= v) {
                return None;
            }
            return Some(Some((key, Arc::from(base.value(row)?))));
        }
        let branch = Branch::new(&bytes)?;
        if lower.is_some_and(|v| branch.pivot <= v) || upper.is_some_and(|v| branch.pivot >= v) {
            return None;
        }
        if low < branch.pivot {
            let first = self.first_base(branch.left, low, lower, Some(branch.pivot), depth + 1)?;
            if first.is_some() {
                return Some(first);
            }
        }
        self.first_base(
            branch.right,
            low.max(branch.pivot),
            Some(branch.pivot),
            upper,
            depth + 1,
        )
    }
    fn first_delta(
        &self,
        root: Id,
        query: Span,
        bounds: Span,
        previous: Option<u8>,
    ) -> Option<Option<(u128, Id)>> {
        if root == empty() || query.high < bounds.low || query.low > bounds.high {
            return Some(None);
        }
        let bytes = self.load(root)?;
        match Node::new(&bytes)? {
            Node::Leaf { key, value } => {
                if key < bounds.low || key > bounds.high {
                    return None;
                }
                Some(
                    value
                        .filter(|_| query.low <= key && key <= query.high)
                        .map(|v| (key, v)),
                )
            }
            Node::Branch {
                representative,
                bit,
                left,
                right,
            } => {
                let low = prefix(representative, bit);
                let high = low
                    | if bit == 0 {
                        u128::MAX
                    } else {
                        u128::MAX >> bit
                    };
                if previous.is_some_and(|p| p >= bit) || low < bounds.low || high > bounds.high {
                    return None;
                }
                let middle = low | (1u128 << (127 - bit));
                let first = self.first_delta(
                    left,
                    query,
                    Span {
                        low,
                        high: middle - 1,
                    },
                    Some(bit),
                )?;
                if first.is_some() {
                    return Some(first);
                }
                self.first_delta(right, query, Span { low: middle, high }, Some(bit))
            }
        }
    }
}

/// Optional values in a bounded contiguous range of integer keys.
///
/// Callers choose a slot budget from actual membership and keep their sparse
/// representation when the key span exceeds that budget.
pub struct DenseRange<T> {
    base: u64,
    entries: Vec<Option<T>>,
}

impl<T> DenseRange<T> {
    pub fn with_bounds(first: u64, last: u64, max_slots: usize) -> Option<Self> {
        let width = usize::try_from(last.checked_sub(first)?.checked_add(1)?).ok()?;
        if width > max_slots {
            return None;
        }
        let mut entries = Vec::with_capacity(width);
        entries.resize_with(width, || None);
        Some(Self {
            base: first,
            entries,
        })
    }

    #[inline]
    pub fn get(&self, key: u64) -> Option<&T> {
        self.entries
            .get(usize::try_from(key.checked_sub(self.base)?).ok()?)?
            .as_ref()
    }

    #[inline]
    pub fn insert(&mut self, key: u64, value: T) -> Option<T> {
        let index = key
            .checked_sub(self.base)
            .and_then(|index| usize::try_from(index).ok())
            .expect("key precedes dense range");
        self.entries[index].replace(value)
    }

    #[inline]
    pub fn remove(&mut self, key: u64) -> Option<T> {
        self.entries
            .get_mut(usize::try_from(key.checked_sub(self.base)?).ok()?)?
            .take()
    }
}

#[cfg(test)]
mod tests {
    use super::DenseRange;

    #[test]
    fn bounds_holes_replacements_and_removals_preserve_full_values() {
        assert!(DenseRange::<u64>::with_bounds(0, u64::MAX, usize::MAX).is_none());
        assert!(DenseRange::<u64>::with_bounds(5, 4, 10).is_none());
        assert!(DenseRange::<u64>::with_bounds(5, 15, 10).is_none());
        let base = u64::MAX - 3;
        let mut table = DenseRange::with_bounds(base, u64::MAX, 4).unwrap();
        assert_eq!(table.insert(base, 0), None);
        assert_eq!(table.insert(u64::MAX, u64::MAX), None);
        assert_eq!(table.insert(base, 7), Some(0));
        assert_eq!(table.get(base - 1), None);
        assert_eq!(table.get(base + 1), None);
        assert_eq!(table.get(u64::MAX), Some(&u64::MAX));
        assert_eq!(table.remove(base - 1), None);
        assert_eq!(table.remove(base + 1), None);
        assert_eq!(table.remove(base), Some(7));
        assert_eq!(table.remove(base), None);
        assert_eq!(table.get(base), None);
        assert_eq!(table.get(u64::MAX), Some(&u64::MAX));
    }
}

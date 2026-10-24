//! First-match lookup that reuses a safe prefix of a record iterator.

/// `fresh` must return equivalent iterators and `key` must be deterministic.
/// Increasing queries can reuse the cursor while every consumed key was at
/// most the preceding query. Repeated queries reuse their last result; other
/// orders retain ordinary first-match lookup.
pub struct ForwardLookup<F, K, I: Iterator> {
    fresh: F,
    key: K,
    next: core::iter::Fuse<I>,
    previous: Option<usize>,
    forward: bool,
    found: Option<I::Item>,
}

impl<F, K, I> ForwardLookup<F, K, I>
where
    F: Fn() -> I,
    I: Iterator,
    I::Item: Copy,
    K: Fn(&I::Item) -> usize,
{
    pub fn new(fresh: F, key: K) -> Self {
        let next = fresh().fuse();
        Self {
            fresh,
            key,
            next,
            previous: None,
            forward: true,
            found: None,
        }
    }

    // Keep cursor state out of callers that also decode or clone record data.
    #[inline(never)]
    pub fn find(&mut self, wanted: usize) -> Option<I::Item> {
        if self.previous == Some(wanted) {
            return self.found;
        }
        self.forward &= self.previous.is_none_or(|previous| wanted > previous);
        self.previous = Some(wanted);
        let found = if self.forward {
            self.next.find(|item| {
                let key = (self.key)(item);
                self.forward &= key <= wanted;
                key == wanted
            })
        } else {
            (self.fresh)().find(|item| (self.key)(item) == wanted)
        };
        self.found = found;
        found
    }
}

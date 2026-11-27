//! The raw `.drectve` sections of an object, without allocating for the
//! usual single section.
/// Cache the allocation-free common case; multiple sections use a lazy scan.
#[derive(Clone, Default)]
pub(crate) struct RawSectionsCache<'a> {
    first: Option<&'a [u8]>,
    multiple: bool,
}
impl<'a> RawSectionsCache<'a> {
    pub(crate) fn push(&mut self, data: &'a [u8]) {
        self.multiple |= self.first.replace(data).is_some();
    }
    pub(crate) fn iter<I: Iterator<Item = &'a [u8]>>(&self, fallback: I) -> RawSections<'a, I> {
        if self.multiple { RawSections::Multiple(fallback) } else { RawSections::Single(self.first.into_iter()) }
    }
}
pub enum RawSections<'a, I> {
    Single(std::option::IntoIter<&'a [u8]>),
    Multiple(I),
}
impl<'a, I: Iterator<Item = &'a [u8]>> Iterator for RawSections<'a, I> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Single(one) => one.next(),
            Self::Multiple(many) => many.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_section_cache_only_visits_fallback_for_multiples() {
        for count in 0..=2 {
            let mut cache = RawSectionsCache::default();
            for _ in 0..count {
                cache.push(b"x");
            }
            let visited = std::cell::Cell::new(false);
            let fallback = [b"a".as_slice(), b"b"].into_iter().inspect(|_| visited.set(true));
            let values: Vec<_> = cache.iter(fallback).collect();
            assert_eq!(visited.get(), count > 1);
            assert_eq!(values.len(), count);
        }
    }
}

//! GNU offsets are decoded first; native cached rows can certify names later.
use rustc_hash::FxHashMap;
use std::ops::Range;
use std::sync::OnceLock;
type Members<'a> = FxHashMap<usize, Vec<&'a [u8]>>;
pub struct Index<'a> {
    data: &'a [u8],
    bytes: &'a [u8],
    wide: bool,
    runs: Vec<(usize, Range<usize>)>,
    monotonic: bool,
    names: OnceLock<Option<Members<'a>>>,
}
impl<'a> Index<'a> {
    /// Public callers retain eager malformed-name rejection.
    pub fn parse(data: &'a [u8], wide: bool) -> Option<Self> {
        let index = Self::deferred(data, wide)?;
        index.validate()?;
        Some(index)
    }
    /// Archive expansion must certify every row or call validate before publish.
    pub(crate) fn deferred(data: &'a [u8], wide: bool) -> Option<Self> {
        if wide { Self::parse_words::<8>(data) } else { Self::parse_words::<4>(data) }
    }
    fn parse_words<const WIDTH: usize>(data: &'a [u8]) -> Option<Self> {
        let word = |bytes: &[u8]| -> Option<usize> {
            if WIDTH == 4 {
                Some(u32::from_be_bytes(bytes.try_into().ok()?) as usize)
            } else {
                usize::try_from(u64::from_be_bytes(bytes.try_into().ok()?)).ok()
            }
        };
        let count = word(data.get(..WIDTH)?)?;
        let start = count.checked_add(1)?.checked_mul(WIDTH)?;
        let offsets = data.get(WIDTH..start)?;
        let bytes = data.get(start..)?;
        let mut runs: Vec<(usize, Range<usize>)> = Vec::new();
        let mut monotonic = true;
        for (slot, bytes) in offsets.as_chunks::<WIDTH>().0.iter().enumerate() {
            let offset = word(bytes)?;
            if let Some((last, _)) = runs.last() {
                if offset == *last {
                    continue;
                }
                monotonic &= offset > *last;
            }
            if let Some((_, range)) = runs.last_mut() {
                range.end = slot;
            }
            runs.push((offset, slot..count));
        }
        Some(Self { data, bytes, wide: WIDTH == 8, runs, monotonic, names: OnceLock::new() })
    }
    pub fn groups(&self) -> Option<&[(usize, Range<usize>)]> {
        self.monotonic.then_some(&self.runs)
    }
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn is_empty(&self, offset: usize) -> bool {
        if self.monotonic {
            return self.runs.binary_search_by_key(&offset, |(offset, _)| *offset).is_err();
        }
        self.table().is_none_or(|members| !members.contains_key(&offset))
    }
    fn table(&self) -> Option<&Members<'a>> {
        self.names
            .get_or_init(|| {
                let (names, _) = super::insertion::gnu(self.data, self.wide)?;
                let mut members: Members<'a> = FxHashMap::default();
                for (offset, rows) in &self.runs {
                    members.entry(*offset).or_default().extend_from_slice(&names[rows.clone()]);
                }
                Some(members)
            })
            .as_ref()
    }
    pub fn validate(&self) -> Option<()> {
        self.table().map(|_| ())
    }
    pub fn names(&self, offset: usize) -> &[&'a [u8]] {
        self.table().and_then(|members| members.get(&offset)).map_or(&[], Vec::as_slice)
    }
    /// Compatibility accessor; ordinary expansion never materializes names.
    pub fn raw_names(&self, offset: usize) -> Option<(&'a [u8], usize)> {
        let runs = self.groups()?;
        if runs.binary_search_by_key(&offset, |(offset, _)| *offset).is_err() {
            return Some((&[], 0));
        }
        let names = self.names(offset);
        let first = names.first()?;
        let last = names.last()?;
        let start = first.as_ptr() as usize - self.data.as_ptr() as usize;
        let end = last.as_ptr() as usize + last.len() + 1 - self.data.as_ptr() as usize;
        Some((self.data.get(start..end)?, names.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::Index;
    #[test]
    fn deferred_syntax_requires_completion_while_public_parse_stays_eager() {
        for wide in [false, true] {
            let mut data = Vec::new();
            for word in [1u64, 64] {
                if wide {
                    data.extend(word.to_be_bytes());
                } else {
                    data.extend((word as u32).to_be_bytes());
                }
            }
            data.extend(b"unterminated");
            assert!(Index::parse(&data, wide).is_none());
            let pending = Index::deferred(&data, wide).unwrap();
            assert!(!pending.is_empty(64));
            assert!(pending.validate().is_none());
        }
    }
}

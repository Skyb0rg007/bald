//! GNU lazy extraction is driven by the archive's names and member offsets.
use rustc_hash::FxHashMap;

pub struct Index<'a>(FxHashMap<usize, Vec<&'a [u8]>>);
impl<'a> Index<'a> {
    pub fn parse(data: &'a [u8], wide: bool) -> Option<Self> {
        let width = if wide { 8 } else { 4 };
        let (names, _) = super::insertion::gnu(data, wide)?;
        let mut members: FxHashMap<usize, Vec<&[u8]>> = FxHashMap::default();
        for (slot, name) in names.into_iter().enumerate() {
            let at = slot.checked_add(1)?.checked_mul(width)?;
            let offset = data
                .get(at..at.checked_add(width)?)?
                .iter()
                .try_fold(0usize, |value, &byte| value.checked_mul(256)?.checked_add(usize::from(byte)))?;
            members.entry(offset).or_default().push(name);
        }
        Some(Self(members))
    }
    pub fn names(&self, offset: usize) -> &[&'a [u8]] {
        self.0.get(&offset).map_or(&[], Vec::as_slice)
    }
}
#[cfg(test)]
mod tests {
    use super::Index;
    #[test]
    fn names_stay_with_their_indexed_member_for_both_widths() {
        for wide in [false, true] {
            let mut bytes = Vec::new();
            for value in [3u64, 100, 80, 100] {
                if wide {
                    bytes.extend(value.to_be_bytes());
                } else {
                    bytes.extend((value as u32).to_be_bytes());
                }
            }
            bytes.extend(b"second\0first\0second\0");
            let index = Index::parse(&bytes, wide).unwrap();
            assert_eq!(index.names(100), [b"second".as_slice(), b"second".as_slice()]);
            assert_eq!(index.names(80), [b"first".as_slice()]);
            assert!(index.names(10).is_empty());
            bytes.pop();
            assert!(Index::parse(&bytes, wide).is_none());
        }
    }
}

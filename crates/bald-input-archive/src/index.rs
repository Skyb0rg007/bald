//! GNU names are borrowed as counted runs; only cold indexes publish rows.
use rustc_hash::FxHashMap;
use std::ops::Range;
use std::sync::OnceLock;

type Members<'a> = FxHashMap<usize, Vec<&'a [u8]>>;
pub struct Index<'a> {
    data: &'a [u8],
    wide: bool,
    runs: Vec<(usize, Range<usize>, &'a [u8])>,
    monotonic: bool,
    names: OnceLock<Members<'a>>,
}
impl<'a> Index<'a> {
    pub fn parse(data: &'a [u8], wide: bool) -> Option<Self> {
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
        let mut runs: Vec<(usize, Range<usize>, &[u8])> = Vec::new();
        let mut monotonic = true;
        for (slot, bytes) in offsets.as_chunks::<WIDTH>().0.iter().enumerate() {
            let offset = word(bytes)?;
            if let Some((last, _, _)) = runs.last() {
                if offset == *last {
                    continue;
                }
                monotonic &= offset > *last;
            }
            if let Some((_, range, _)) = runs.last_mut() {
                range.end = slot;
            }
            runs.push((offset, slot..count, &[]));
        }
        let spans = super::index_names::runs(data.get(start..)?, runs.iter().map(|(_, range, _)| range.len()))?;
        for ((_, _, bytes), span) in runs.iter_mut().zip(spans) {
            *bytes = span;
        }
        Some(Self { data, wide: WIDTH == 8, runs, monotonic, names: OnceLock::new() })
    }
    /// None requests cold materialization; a missing indexed member is empty.
    pub fn raw_names(&self, offset: usize) -> Option<(&'a [u8], usize)> {
        if !self.monotonic {
            return None;
        }
        Some(
            self.runs
                .binary_search_by_key(&offset, |(offset, _, _)| *offset)
                .map_or((&[], 0), |row| (self.runs[row].2, self.runs[row].1.len())),
        )
    }
    pub fn is_empty(&self, offset: usize) -> bool {
        self.raw_names(offset).map_or_else(|| self.names(offset).is_empty(), |(_, count)| count == 0)
    }
    pub fn names(&self, offset: usize) -> &[&'a [u8]] {
        let members = self.names.get_or_init(|| {
            // The counted run scan already proved every declared NUL exists.
            let (names, _) = super::insertion::gnu(self.data, self.wide).expect("validated GNU names");
            let mut members: Members<'a> = FxHashMap::default();
            for (offset, rows, _) in &self.runs {
                members.entry(*offset).or_default().extend_from_slice(&names[rows.clone()]);
            }
            members
        });
        members.get(&offset).map_or(&[], Vec::as_slice)
    }
}

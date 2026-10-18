//! Exact selector dependencies, encoded as canonical runs of stub addresses.
pub const WIDTH: usize = 16;
#[derive(Default)]
pub struct SelectorRefs(Vec<u8>);
impl SelectorRefs {
    pub fn from_values(values: impl Iterator<Item = u64>) -> Self {
        let mut values: Vec<_> = values.collect();
        values.sort_unstable();
        values.dedup();
        let mut bytes = Vec::new();
        let mut at = 0;
        while at < values.len() {
            let start = values[at];
            let stride = values
                .get(at + 1)
                .and_then(|&next| u32::try_from(next - start).ok())
                .unwrap_or(0);
            let mut count = 1;
            while count < u32::MAX as usize
                && at + count < values.len()
                && values.get(at + count).copied()
                    == start.checked_add(count as u64 * u64::from(stride))
            {
                count += 1;
            }
            bytes.extend_from_slice(&start.to_le_bytes());
            bytes.extend_from_slice(&(count as u32).to_le_bytes());
            bytes.extend_from_slice(&stride.to_le_bytes());
            at += count;
        }
        Self(bytes)
    }
    pub fn copy_from(bytes: &[u8]) -> Self {
        assert!(bytes.len().is_multiple_of(WIDTH));
        Self(bytes.to_vec())
    }
    pub fn encoded(&self) -> &[u8] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len() / WIDTH
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn values(&self) -> impl Iterator<Item = u64> + '_ {
        values(&self.0)
    }
}
pub fn valid(bytes: &[u8]) -> bool {
    bytes.as_chunks::<WIDTH>().0.iter().all(|row| {
        let (start, count, stride) = run(row);
        count != 0
            && start
                .checked_add(u64::from(count - 1) * u64::from(stride))
                .is_some()
    })
}
fn run(row: &[u8; WIDTH]) -> (u64, u32, u32) {
    (
        u64::from_le_bytes(row[..8].try_into().unwrap()),
        u32::from_le_bytes(row[8..12].try_into().unwrap()),
        u32::from_le_bytes(row[12..16].try_into().unwrap()),
    )
}
pub fn values(bytes: &[u8]) -> impl Iterator<Item = u64> + '_ {
    bytes.as_chunks::<WIDTH>().0.iter().flat_map(|row| {
        let (start, count, stride) = run(row);
        (0..count).map(move |index| start + u64::from(index) * u64::from(stride))
    })
}

//! Sparse dynsym reference coordinates, with no allocation for small libraries.
use crate::ReadDefinition;
type Row = (usize, usize, u32);
pub struct ReferenceOrder {
    small: [Row; 4],
    len: usize,
    many: Vec<Row>,
    /// Bit `i` set when input `i` has a row: most referrers are objects
    /// with none, rejected before searching the sorted rows.
    inputs: Vec<u64>,
}
impl ReferenceOrder {
    pub fn new(events: &[ReadDefinition<'_>]) -> Self {
        let mut out = Self { small: [(0, 0, 0); 4], len: 0, many: Vec::new(), inputs: Vec::new() };
        for event in events.iter().filter(|event| event.reference) {
            let row = (event.input, std::ptr::from_ref(event.state) as usize, event.symbol);
            if out.len < 4 {
                out.small[out.len] = row;
            } else {
                if out.many.is_empty() {
                    out.many.extend(out.small);
                }
                out.many.push(row);
            }
            out.len += 1;
        }
        if out.len > 4 {
            out.many.sort_by_key(|row| (row.0, row.1));
            out.many.dedup_by_key(|row| (row.0, row.1));
            for &(input, ..) in &out.many {
                if out.inputs.len() <= input / 64 {
                    out.inputs.resize(input / 64 + 1, 0);
                }
                out.inputs[input / 64] |= 1 << (input % 64);
            }
        }
        out
    }
    #[inline]
    pub fn get(&self, input: usize, state: &std::sync::atomic::AtomicU8) -> u32 {
        let key = (input, std::ptr::from_ref(state) as usize);
        if self.len <= 4 {
            self.small[..self.len].iter().find(|row| (row.0, row.1) == key).map_or(0, |row| row.2)
        } else if self.inputs.get(input / 64).is_none_or(|word| word & (1 << (input % 64)) == 0) {
            0
        } else {
            self.many.binary_search_by_key(&key, |row| (row.0, row.1)).map_or(0, |at| self.many[at].2)
        }
    }
}

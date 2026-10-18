//! Keep the common short compilation-unit vector inside its symbol record.

use rustc_hash::FxHashSet;

// Three inline values fit beside Vec's niche in 24 bytes on 64-bit hosts;
// four need a 32-byte enum. Most names never spill.
#[derive(Debug)]
enum Storage {
    Inline { values: [u32; 3], len: u8 },
    Heap(Vec<u32>),
}

#[derive(Debug)]
pub struct CuVector(Storage);

impl Default for CuVector {
    fn default() -> Self {
        Self(Storage::Inline {
            values: [0; 3],
            len: 0,
        })
    }
}

impl PartialEq for CuVector {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}
impl Eq for CuVector {}

impl CuVector {
    #[inline]
    pub fn push(&mut self, value: u32) {
        match &mut self.0 {
            Storage::Inline { values, len } => {
                let used = usize::from(*len);
                if values[..used].contains(&value) {
                    return;
                }
                if used < values.len() {
                    values[used] = value;
                    *len += 1;
                } else {
                    let mut heap = Vec::with_capacity(8);
                    heap.extend_from_slice(values);
                    heap.push(value);
                    self.0 = Storage::Heap(heap);
                }
            }
            // A repeat of the previous entry can never be a first occurrence.
            Storage::Heap(values) => {
                if values.last() != Some(&value) {
                    values.push(value);
                }
            }
        }
    }
    #[inline]
    pub fn as_slice(&self) -> &[u32] {
        match &self.0 {
            Storage::Inline { values, len } => &values[..usize::from(*len)],
            Storage::Heap(values) => values,
        }
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }
    #[inline]
    pub fn dedup(&mut self, seen: &mut FxHashSet<u32>) {
        if let Storage::Heap(values) = &mut self.0 {
            dedup_cu_vector(values, seen);
        }
    }
}

/// Retain first occurrence order and distinct flag bytes for the same CU.
pub fn dedup_cu_vector(vector: &mut Vec<u32>, seen: &mut FxHashSet<u32>) {
    if vector.len() <= 16 {
        let mut unique = 0;
        for i in 0..vector.len() {
            let value = vector[i];
            if !vector[..unique].contains(&value) {
                vector[unique] = value;
                unique += 1;
            }
        }
        vector.truncate(unique);
    } else if !increasing_runs_are_disjoint(vector) {
        seen.clear();
        vector.retain(|value| seen.insert(*value));
    }
}

/// Whether `vector`, ordered by unit and then flags, is one strictly
/// increasing run or two disjoint ones. Values arrive in unit order, first
/// from pubnames and then from pubtypes, so this proves most long vectors
/// duplicate-free without hashing them.
fn increasing_runs_are_disjoint(vector: &[u32]) -> bool {
    let key = |value: u32| value.rotate_left(8);
    let mut breaks = (1..vector.len()).filter(|&i| key(vector[i]) <= key(vector[i - 1]));
    let Some(split) = breaks.next() else {
        return true;
    };
    if breaks.next().is_some() {
        return false;
    }
    let (mut first, mut second) = (vector[..split].iter(), vector[split..].iter());
    let (mut a, mut b) = (first.next(), second.next());
    while let (Some(&x), Some(&y)) = (a, b) {
        match key(x).cmp(&key(y)) {
            std::cmp::Ordering::Less => a = first.next(),
            std::cmp::Ordering::Greater => b = second.next(),
            std::cmp::Ordering::Equal => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests;

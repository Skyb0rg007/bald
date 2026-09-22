//! Keep the common short compilation-unit vector inside its symbol record.

use rustc_hash::FxHashSet;

#[derive(Debug)]
enum Storage {
    Inline { values: [u32; 4], len: u8 },
    Heap(Vec<u32>),
}

#[derive(Debug)]
pub struct CuVector(Storage);

impl Default for CuVector {
    fn default() -> Self {
        Self(Storage::Inline {
            values: [0; 4],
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
    pub fn as_slice(&self) -> &[u32] {
        match &self.0 {
            Storage::Inline { values, len } => &values[..usize::from(*len)],
            Storage::Heap(values) => values,
        }
    }
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }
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
    } else {
        seen.clear();
        vector.retain(|value| seen.insert(*value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inline_and_spilled_vectors_preserve_first_occurrences_and_flags() {
        let mut seen = FxHashSet::default();
        for count in [0, 1, 4, 5, 16, 17, 200] {
            let mut actual = CuVector::default();
            let mut expected = Vec::new();
            for i in 0..count {
                let value = ((i % 3) << 24) | ((count - i) % 7);
                actual.push(value);
                actual.push(value);
                if !expected.contains(&value) {
                    expected.push(value);
                }
            }
            actual.dedup(&mut seen);
            assert_eq!(actual.as_slice(), expected);
        }
    }
}

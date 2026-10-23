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
#[inline]
pub fn dedup_cu_vector(vector: &mut Vec<u32>, seen: &mut FxHashSet<u32>) {
    if vector.len() <= 16 {
        let unique = dedup_short(vector);
        vector.truncate(unique);
    } else if !dedup_increasing_runs(vector) {
        dedup_unordered(vector, seen);
    }
}

// Isolate the bounded quadratic filter from the long-vector algorithms so
// their control flow does not affect the generated short-vector search loop.
#[inline(never)]
#[expect(
    clippy::manual_contains,
    reason = "Use a scalar search for at most 16 values; benchmarked in benches/dedup.rs"
)]
fn dedup_short(vector: &mut [u32]) -> usize {
    let mut unique = 0;
    for i in 0..vector.len() {
        let value = vector[i];
        if !vector[..unique].iter().any(|&old| old == value) {
            vector[unique] = value;
            unique += 1;
        }
    }
    unique
}

#[inline(never)]
fn dedup_unordered(vector: &mut Vec<u32>, seen: &mut FxHashSet<u32>) {
    seen.clear();
    vector.retain(|value| seen.insert(*value));
}

/// Deduplicate one or two strictly increasing unit/flag runs, preserving the
/// first run and the order of new values in the second. More runs fall back
/// without modifying the input.
#[inline(never)]
fn dedup_increasing_runs(vector: &mut Vec<u32>) -> bool {
    let key = |value: u32| value.rotate_left(8);
    let Some(split) = first_break(vector) else {
        return true;
    };
    if first_break(&vector[split..]).is_some() {
        return false;
    }
    let (mut first, mut unique) = (0, split);
    let len = vector.len();
    for read in split..len {
        let value = vector[read];
        while first < split && key(vector[first]) < key(value) {
            first += 1;
        }
        if first == split {
            // The rest of the second run follows every value in the first.
            if unique != read {
                vector.copy_within(read.., unique);
            }
            vector.truncate(unique + len - read);
            return true;
        }
        if vector[first] != value {
            if unique != read {
                vector[unique] = value;
            }
            unique += 1;
        }
    }
    vector.truncate(unique);
    true
}

// Test four adjacent pairs per branch. Sorted vectors need no per-value
// early-exit branch; resolve the exact position only in the first bad block.
#[inline(never)]
fn first_break(vector: &[u32]) -> Option<usize> {
    let (&first, rest) = vector.split_first()?;
    let (blocks, tail) = rest.as_chunks::<4>();
    let mut previous = first.rotate_left(8);
    let mut at = 1;
    for &[a, b, c, d] in blocks {
        let (a, b, c, d) = (
            a.rotate_left(8),
            b.rotate_left(8),
            c.rotate_left(8),
            d.rotate_left(8),
        );
        if (a <= previous) | (b <= a) | (c <= b) | (d <= c) {
            return Some(if a <= previous {
                at
            } else if b <= a {
                at + 1
            } else if c <= b {
                at + 2
            } else {
                at + 3
            });
        }
        previous = d;
        at += 4;
    }
    for &value in tail {
        let value = value.rotate_left(8);
        if value <= previous {
            return Some(at);
        }
        previous = value;
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests;

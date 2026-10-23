// Frozen deduplication from f128a5bbd.
use rustc_hash::FxHashSet;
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

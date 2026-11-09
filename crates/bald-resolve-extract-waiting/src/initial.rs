//! Stable bounded ordering for references already enumerated by queue position.
mod policy;
#[cfg(test)]
mod tests;

/// Preserve the exact tuple comparison order. Other resources, large domains
/// and nonmonotone positions use the original comparison sort.
pub fn sort(rows: &mut [(usize, usize)], domain: usize) {
    if policy::selected(rows.len(), domain) && linear(rows, domain) {
        return;
    }
    // Equal rows are identical, so any unstable sort gives the same rows.
    if rows.len() >= 1 << 15 && rayon::current_num_threads() > 1 {
        use rayon::slice::ParallelSliceMut;
        rows.par_sort_unstable();
    } else {
        rows.sort_unstable();
    }
}

#[inline(never)]
fn linear(rows: &mut [(usize, usize)], domain: usize) -> bool {
    if domain == 0 || domain > 1 << 20 || rows.len() > 1 << 20 {
        return false;
    }
    let mut counts = vec![0usize; domain];
    let mut previous = None;
    for &(key, position) in rows.iter() {
        if key >= domain || previous.is_some_and(|old| position <= old) {
            return false;
        }
        counts[key] += 1;
        previous = Some(position);
    }
    let mut start = 0;
    for count in &mut counts {
        let len = *count;
        *count = start;
        start += len;
    }
    // Full usize queue positions: no packed IDs, truncation or sentinels.
    let mut positions = vec![0usize; rows.len()];
    for &(key, position) in rows.iter() {
        positions[counts[key]] = position;
        counts[key] += 1;
    }
    // Each bucket is already in position order because the input was. counts
    // now holds bucket ends; empty priorities require no special case.
    start = 0;
    for (key, end) in counts.into_iter().enumerate() {
        for (row, &position) in rows[start..end].iter_mut().zip(&positions[start..end]) {
            *row = (key, position);
        }
        start = end;
    }
    true
}

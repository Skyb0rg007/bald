/// Page ranges owned by read-only mappings, never crossing an unknown gap.
#[cfg(target_os = "linux")]
pub fn input_discard_chunks(mut ranges: Vec<(usize, usize)>, page: usize) -> Vec<(usize, usize)> {
    if page.is_power_of_two() {
        ranges.sort_unstable_by_key(|&(start, _)| start);
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for (start, len) in ranges {
            if len == 0 || start % page != 0 {
                continue;
            }
            let Some(end) = len
                .div_ceil(page)
                .checked_mul(page)
                .and_then(|len| start.checked_add(len))
            else {
                continue;
            };
            if let Some((base, bytes)) = merged.last_mut()
                && start <= *base + *bytes
            {
                *bytes = end.max(*base + *bytes) - *base;
            } else {
                merged.push((start, end - start));
            }
        }
        ranges = merged;
    }
    // Keep enough independent work when one archive spans many GiB.
    const CHUNK: usize = 32 << 20;
    ranges
        .into_iter()
        .flat_map(|(start, len)| {
            (0..len)
                .step_by(CHUNK)
                .map(move |offset| (start + offset, (len - offset).min(CHUNK)))
        })
        .collect()
}

#[cfg(all(test, target_os = "linux", target_pointer_width = "64"))]
mod tests;

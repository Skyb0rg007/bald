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
            let Some(end) = len.div_ceil(page).checked_mul(page).and_then(|len| start.checked_add(len)) else {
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
        .flat_map(|(start, len)| (0..len).step_by(CHUNK).map(move |offset| (start + offset, (len - offset).min(CHUNK))))
        .collect()
}

/// Map the pages under `bytes` into this process now, in one pass. Left to
/// first touch, many threads reading one mapping at random queue on its
/// page-table locks, and read a file that is not cached a page at a time.
pub fn populate_read(bytes: &[u8]) {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: sysconf reads a scalar process property without pointers.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(0);
        if !page.is_power_of_two() || bytes.is_empty() {
            return;
        }
        let start = bytes.as_ptr() as usize & !(page - 1);
        let len = bytes.as_ptr() as usize + bytes.len() - start;
        // SAFETY: populating changes no mapping and no byte; a range the
        // kernel will not populate is left as it was.
        if unsafe { libc::madvise(start as *mut _, len, libc::MADV_POPULATE_READ) } != 0 {
            // Kernels before 5.14 cannot: touch each page instead.
            for at in bytes.iter().step_by(page) {
                // SAFETY: `at` borrows a byte of the live slice.
                std::hint::black_box(unsafe { std::ptr::read_volatile(at) });
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = bytes;
}

#[cfg(all(test, target_os = "linux", target_pointer_width = "64"))]
mod tests;

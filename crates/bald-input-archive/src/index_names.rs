//! Counted GNU name publication; no second per-name libc feature dispatch.
pub(super) fn parse(bytes: &[u8], count: usize) -> Option<Vec<&[u8]>> {
    if count > bytes.len() {
        return None;
    }
    let names = Vec::with_capacity(count);
    if count == 0 {
        return Some(names);
    }
    #[cfg(target_arch = "x86_64")]
    let (mut names, mut written, mut start, mut base) = (names, 0, 0, 0);
    #[cfg(not(target_arch = "x86_64"))]
    let (written, start, base) = (0, 0, 0);
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::{_mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_setzero_si128};
        while bytes.len() - base >= 16 {
            // SAFETY: SSE2 is mandatory on x86-64, and the loop bounds the
            // entire unaligned load. Every set bit names an in-bounds NUL.
            let mut zeros = unsafe {
                _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128(bytes.as_ptr().add(base).cast()), _mm_setzero_si128()))
            } as u32;
            while zeros != 0 {
                let end = base + zeros.trailing_zeros() as usize;
                // SAFETY: previous matches precede this one, and capacity is
                // count. Return immediately when the last slot is written.
                unsafe {
                    names.as_mut_ptr().add(written).write(bytes.get_unchecked(start..end));
                }
                written += 1;
                if written == count {
                    // SAFETY: exactly count initialized slice entries.
                    unsafe {
                        names.set_len(count);
                    }
                    return Some(names);
                }
                start = end + 1;
                zeros &= zeros - 1;
            }
            base += 16;
        }
    }
    scalar(bytes, count, names, written, start, base)
}

#[inline(always)]
fn scalar<'a>(
    bytes: &'a [u8],
    count: usize,
    mut names: Vec<&'a [u8]>,
    mut written: usize,
    mut start: usize,
    base: usize,
) -> Option<Vec<&'a [u8]>> {
    if count == 0 {
        return Some(names);
    }
    for (at, &byte) in bytes[base..].iter().enumerate() {
        if byte == 0 {
            let end = base + at;
            // SAFETY: the iterator bounds end, matches are ordered, and
            // written remains strictly below the allocated count.
            unsafe {
                names.as_mut_ptr().add(written).write(bytes.get_unchecked(start..end));
            }
            written += 1;
            if written == count {
                // SAFETY: exactly count initialized slice entries.
                unsafe {
                    names.set_len(count);
                }
                return Some(names);
            }
            start = end + 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{parse, scalar};
    #[test]
    fn every_alignment_name_length_and_truncated_terminator() {
        let expected: Vec<Vec<u8>> =
            (0..80).map(|n| (0..n).map(|i| ((i * 73 + n) % 255 + 1) as u8).collect()).collect();
        for padding in 0..32 {
            let mut data = vec![0xff; padding];
            for name in &expected {
                data.extend_from_slice(name);
                data.push(0);
            }
            let end = data.len();
            data.extend(b"unterminated");
            let portable = |bytes: &[u8], count| {
                scalar(bytes, count, Vec::with_capacity(count), 0, 0, 0)
                    .map(|names| names.into_iter().map(<[u8]>::to_vec).collect::<Vec<_>>())
            };
            assert_eq!(portable(&data[padding..], expected.len()).unwrap(), expected);
            assert!(portable(&data[padding..end - 1], expected.len()).is_none());
            assert!(portable(&data[padding..], expected.len() + 1).is_none());
            assert!(portable(&data[padding..], 0).unwrap().is_empty());
            let names = parse(&data[padding..], expected.len()).unwrap();
            assert!(names.iter().zip(&expected).all(|(actual, expected)| *actual == expected.as_slice()));
            assert!(parse(&data[padding..end - 1], expected.len()).is_none());
            assert!(parse(&data[padding..], expected.len() + 1).is_none());
            assert!(parse(&data[padding..], 0).unwrap().is_empty());
        }
    }
}

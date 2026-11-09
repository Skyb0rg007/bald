//! Find only member boundaries in the GNU name stream, without publishing rows.
struct State<'a, I> {
    counts: I,
    remaining: usize,
    start: usize,
    spans: Vec<&'a [u8]>,
}
impl<'a, I: Iterator<Item = usize>> State<'a, I> {
    #[inline(always)]
    fn zero(&mut self, bytes: &'a [u8], base: usize, mask: u32) -> Option<bool> {
        self.remaining -= 1;
        if self.remaining != 0 {
            return Some(false);
        }
        let end = base + mask.trailing_zeros() as usize + 1;
        self.spans.push(&bytes[self.start..end]);
        self.start = end;
        match self.counts.next() {
            Some(0) => None,
            Some(count) => {
                self.remaining = count;
                Some(false)
            }
            None => Some(true),
        }
    }
}
pub(super) fn runs(bytes: &[u8], mut counts: impl Iterator<Item = usize>) -> Option<Vec<&[u8]>> {
    let Some(remaining) = counts.next() else {
        return Some(Vec::new());
    };
    if remaining == 0 {
        return None;
    }
    let state = State { spans: Vec::with_capacity(counts.size_hint().0 + 1), counts, remaining, start: 0 };
    #[cfg(target_arch = "x86_64")]
    let (mut state, mut base) = (state, 0);
    #[cfg(not(target_arch = "x86_64"))]
    let base = 0;
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::{_mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_setzero_si128};
        while bytes.len() - base >= 16 {
            // SAFETY: SSE2 is mandatory on x86-64; the loop bounds all16 bytes.
            let mut zeros = unsafe {
                _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128(bytes.as_ptr().add(base).cast()), _mm_setzero_si128()))
            } as u32;
            while zeros != 0 {
                if state.zero(bytes, base, zeros)? {
                    return Some(state.spans);
                }
                zeros &= zeros - 1;
            }
            base += 16;
        }
    }
    scalar(bytes, state, base)
}
#[inline(always)]
fn scalar<'a>(
    bytes: &'a [u8],
    mut state: State<'a, impl Iterator<Item = usize>>,
    base: usize,
) -> Option<Vec<&'a [u8]>> {
    for (at, &byte) in bytes[base..].iter().enumerate() {
        if byte == 0 && state.zero(bytes, base + at, 1)? {
            return Some(state.spans);
        }
    }
    None
}
#[cfg(test)]
mod tests {
    use super::{State, runs, scalar};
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
            for group in [1, 2, 8, 16, 40, 80] {
                let counts = vec![group; 80 / group];
                let found = runs(&data[padding..], counts.clone().into_iter()).unwrap();
                let state =
                    State { counts: counts[1..].iter().copied(), remaining: counts[0], start: 0, spans: Vec::new() };
                assert_eq!(scalar(&data[padding..], state, 0).unwrap(), found);
                let decoded: Vec<_> =
                    found.iter().flat_map(|run| run[..run.len() - 1].split(|&byte| byte == 0)).collect();
                assert_eq!(decoded, expected.iter().map(Vec::as_slice).collect::<Vec<_>>());
                assert!(runs(&data[padding..end - 1], counts.into_iter()).is_none());
            }
            assert!(runs(&data[padding..], [81].into_iter()).is_none());
            assert!(runs(&data[padding..], [].into_iter()).unwrap().is_empty());
        }
    }
}

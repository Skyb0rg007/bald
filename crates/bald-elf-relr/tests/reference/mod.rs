// Frozen implementation from d4296c340 for differential checks.
/// Encode with `word`-byte RELR entries: an ELFCLASS32 image's entries are
/// four bytes, so each bitmap covers 31 words rather than 63. The returned
/// values fit in `word` bytes.
pub fn encode_relr_words(addrs: &mut [u64], word: u64) -> Vec<u64> {
    let bits = word * 8 - 1;
    addrs.sort_unstable();
    let mut out: Vec<u64> = Vec::new();
    let mut i = 0usize;
    while i < addrs.len() {
        let base = addrs[i];
        debug_assert!(
            base.is_multiple_of(word),
            "RELR address {base:#x} not word-aligned"
        );
        out.push(base);
        i += 1;
        // A repeated base would sit below the bitmap's first slot; every
        // later repeat lands on a bit already set.
        while addrs.get(i) == Some(&base) {
            i += 1;
        }
        let mut cursor = base + word;
        loop {
            let mut bitmap: u64 = 0;
            let window_end = cursor + bits * word;
            while i < addrs.len() && addrs[i] < window_end {
                let a = addrs[i];
                debug_assert!(
                    a.is_multiple_of(word),
                    "RELR address {a:#x} not word-aligned"
                );
                let bit = (a - cursor) / word;
                bitmap |= 1u64 << bit;
                i += 1;
            }
            if bitmap != 0 {
                out.push((bitmap << 1) | 1);
                cursor = window_end;
            } else {
                break;
            }
        }
    }
    out
}

//! Preserve reachable DWARF 2--4 location rows without changing dead-only lists.

/// Repair a GNU zero tombstone only when another row in the same input list
/// survives. Effective relocations (excluding NONE) distinguish a zero-valued
/// entry from a real terminator.
/// Wholly dead lists keep GNU's zero termination; explicit policies are handled
/// by the caller. Invalid lists and ambiguous relocated zero bases are left untouched.
pub fn preserve_live_rows<I: Clone + Iterator<Item = u64>>(
    source: &[u8],
    output: &mut [u8],
    word: usize,
    big: bool,
    relocations: I,
) -> Option<usize> {
    if !matches!(word, 4 | 8) || output.len() < source.len() {
        return None;
    }
    if !relocations.clone().is_sorted() {
        let mut offsets: Vec<_> = relocations.collect();
        offsets.sort_unstable();
        return ordered(source, output, word, big, offsets.into_iter());
    }
    ordered(source, output, word, big, relocations)
}

fn number(bytes: &[u8], at: usize, width: usize, big: bool) -> Option<u64> {
    let field = bytes.get(at..at.checked_add(width)?)?;
    Some(if big {
        field.iter().fold(0, |n, &b| n << 8 | u64::from(b))
    } else {
        field.iter().rev().fold(0, |n, &b| n << 8 | u64::from(b))
    })
}

fn ordered(
    source: &[u8],
    output: &mut [u8],
    word: usize,
    big: bool,
    relocations: impl Iterator<Item = u64>,
) -> Option<usize> {
    let mut relocations = relocations.peekable();
    let (mut at, mut pending) = (0, None);
    let mut last_terminator = 0;
    let maximum = if word == 4 { u64::from(u32::MAX) } else { u64::MAX };
    let mut spans = Vec::new();
    while at + 2 * word <= source.len() {
        while relocations.peek().is_some_and(|&offset| offset < at as u64) {
            relocations.next();
        }
        let low_relocated = relocations.peek().is_some_and(|&offset| offset < (at + word) as u64);
        let relocated = relocations.peek().is_some_and(|&offset| offset < (at + 2 * word) as u64);
        let low = number(source, at, word, big)?;
        let high = number(source, at + word, word, big)?;
        if (low, high) == (0, 0) && !relocated {
            pending = None;
            at += 2 * word;
            last_terminator = at;
            continue;
        }
        if low == maximum && !low_relocated {
            // Zero may be a discarded base or a valid address zero. Without
            // target ownership, do not misclassify relative rows as survivors.
            if relocated && number(output, at + word, word, big)? == 0 {
                return None;
            }
            at += 2 * word; // Base-address selections have no expression.
            continue;
        }
        let length = number(source, at + 2 * word, 2, big)? as usize;
        let end = at.checked_add(2 * word + 2)?.checked_add(length)?;
        if end > source.len() {
            return None;
        }
        let zero = number(output, at, word, big)? == 0 && number(output, at + word, word, big)? == 0;
        if zero && relocated {
            pending.get_or_insert(at);
        } else if let Some(start) = pending.take() {
            spans.push((start, at));
        }
        at = end;
    }
    if last_terminator != at || source[at..].iter().any(|&byte| byte != 0) {
        return None;
    }
    let mut repaired = 0;
    for (mut start, end) in spans {
        while start < end {
            let low = number(output, start, word, big)?;
            if low == maximum {
                start += 2 * word;
                continue;
            }
            for field in [start, start + word] {
                output[field..field + word].fill(0);
                output[field + if big { word - 1 } else { 0 }] = 1;
            }
            repaired += 1;
            start += 2 * word + 2 + number(source, start + 2 * word, 2, big)? as usize;
        }
    }
    Some(repaired)
}

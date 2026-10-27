//! LLVM byte-glob validation and normalization for the shared GNU matcher.
//! A name without wildcard syntax is exact, including any backslashes.
pub fn has_wildcards(pattern: &[u8]) -> bool {
    pattern
        .iter()
        .any(|byte| matches!(byte, b'*' | b'?' | b'['))
}

/// Validate LLVM glob grammar. Only allocate when class members need escaping
/// for the GNU matcher: LLVM treats nested `[` and backslashes literally.
pub fn normalize(pattern: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    if !has_wildcards(pattern) {
        return Ok(None);
    }
    let mut output: Option<Vec<u8>> = None;
    let mut at = 0;
    while let Some(relative) = memchr::memchr2(b'[', b'\\', &pattern[at..]) {
        let index = at + relative;
        if let Some(output) = &mut output {
            output.extend_from_slice(&pattern[at..index]);
        }
        if pattern[index] == b'\\' {
            if index + 1 == pattern.len() {
                return Err("invalid glob pattern: trailing backslash");
            }
            if let Some(output) = &mut output {
                output.extend_from_slice(&pattern[index..index + 2]);
            }
            at = index + 2;
            continue;
        }
        let end =
            class_len(&pattern[index..])?.ok_or("invalid glob pattern: unmatched '['")? + index;
        if matches!(&pattern[index..end], b"[!]" | b"[^]") {
            output
                .get_or_insert_with(|| pattern[..index].to_vec())
                .push(b'?');
            at = end;
            continue;
        }
        let mut cursor = index;
        for relative in memchr::memchr2_iter(b'[', b'\\', &pattern[index + 1..end - 1]) {
            let special = index + 1 + relative;
            if let Some(output) = &mut output {
                output.extend_from_slice(&pattern[cursor..special]);
            } else {
                output = Some(pattern[..special].to_vec());
            }
            let output = output.as_mut().unwrap();
            output.push(b'\\');
            output.push(pattern[special]);
            cursor = special + 1;
        }
        if let Some(output) = &mut output {
            output.extend_from_slice(&pattern[cursor..end]);
        }
        at = end;
    }
    if let Some(output) = &mut output {
        output.extend_from_slice(&pattern[at..]);
    }
    Ok(output)
}

/// A bracket expression's byte length. LLVM classes have no nested POSIX
/// classes or backslash escapes. A leading `]` is an ordinary member.
pub fn class_len(pattern: &[u8]) -> Result<Option<usize>, &'static str> {
    if pattern.first() != Some(&b'[') {
        return Ok(None);
    }
    let mut at = 1;
    let first = at;
    if matches!(pattern.get(at), Some(b'!' | b'^')) {
        at += 1;
    }
    while at < pattern.len() && (at == first || pattern[at] != b']') {
        let low = pattern[at];
        at += 1;
        if pattern.get(at) == Some(&b'-') && pattern.get(at + 1).is_some_and(|b| *b != b']') {
            if low > pattern[at + 1] {
                return Err("invalid glob pattern: reversed character range");
            }
            at += 2;
        }
    }
    Ok((at < pattern.len()).then_some(at + 1))
}

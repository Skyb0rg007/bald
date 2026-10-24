use crate::{Terminal, WEAK_DEFINITION};

fn uleb(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = *bytes.get(*at)?;
        *at += 1;
        if shift >= 64 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
}

/// A node's entry, if it has one, and where its edges start. Re-exports and
/// resolvers, which bald never writes, read as malformed.
fn node(trie: &[u8], at: usize) -> Option<(Option<Terminal>, usize)> {
    let mut cursor = at;
    let size = usize::try_from(uleb(trie, &mut cursor)?).ok()?;
    let edges = cursor.checked_add(size)?;
    if size == 0 {
        return Some((None, edges));
    }
    let flags = uleb(trie, &mut cursor)?;
    if flags & !(3 | WEAK_DEFINITION) != 0 {
        return None;
    }
    let value = uleb(trie, &mut cursor)?;
    Some((Some((flags, value)), edges))
}

/// Each edge of the node whose edges start at `at`: its label and child.
fn edges(trie: &[u8], at: usize) -> Option<Vec<(&[u8], usize)>> {
    let count = *trie.get(at)?;
    let mut cursor = at + 1;
    let mut out = Vec::with_capacity(count.into());
    for _ in 0..count {
        let rest = trie.get(cursor..)?;
        let end = rest.iter().position(|&byte| byte == 0)?;
        let label = &rest[..end];
        cursor += end + 1;
        let child = usize::try_from(uleb(trie, &mut cursor)?).ok()?;
        out.push((label, child));
    }
    Some(out)
}

/// `name`'s entry in `trie`: `None` if the trie is malformed.
pub(super) fn lookup(trie: &[u8], name: &[u8]) -> Option<Option<Terminal>> {
    if trie.is_empty() {
        return Some(None);
    }
    let (mut at, mut rest) = (0, name);
    loop {
        let (entry, edges_at) = node(trie, at)?;
        if rest.is_empty() {
            return Some(entry);
        }
        // Labels are never empty, so each step consumes some of the name.
        let next = edges(trie, edges_at)?
            .into_iter()
            .find(|(label, _)| !label.is_empty() && rest.starts_with(label));
        let Some((label, child)) = next else {
            return Some(None);
        };
        rest = &rest[label.len()..];
        at = child;
    }
}

/// Every entry of `trie`; `None` if it is malformed.
pub(super) fn decode(trie: &[u8]) -> Option<Vec<(Vec<u8>, Terminal)>> {
    let mut out = Vec::new();
    if trie.is_empty() {
        return Some(out);
    }
    let mut stack = vec![(0usize, Vec::new())];
    // A well-formed trie visits each node once: more visits mean a cycle.
    let mut visits = 0usize;
    while let Some((at, prefix)) = stack.pop() {
        visits += 1;
        if visits > trie.len() {
            return None;
        }
        let (entry, edges_at) = node(trie, at)?;
        if let Some(entry) = entry {
            out.push((prefix.clone(), entry));
        }
        for (label, child) in edges(trie, edges_at)? {
            if label.is_empty() {
                return None;
            }
            let mut name = prefix.clone();
            name.extend_from_slice(label);
            stack.push((child, name));
        }
    }
    Some(out)
}

//! Versioned, bounded graph snapshots. Counts are little-endian u64; identities
//! stay raw 16-byte values. This is derived cache data, not a linker output.
use crate::Node;
use bald_cache_codec::{Cursor, write_usize};

const MAGIC: &[u8; 8] = b"BALDGRF2";
const RECORD: usize = 26; // ID, two byte flags, edge count

pub(super) fn encode(nodes: &[Node]) -> Option<Vec<u8>> {
    let size = nodes.iter().try_fold(16usize, |size, node| {
        size.checked_add(RECORD)?
            .checked_add(node.edges.len().checked_mul(16)?)
    })?;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(MAGIC);
    write_usize(&mut out, nodes.len());
    for node in nodes {
        out.extend_from_slice(&node.id);
        out.extend_from_slice(&[u8::from(node.root), u8::from(node.live)]);
        write_usize(&mut out, node.edges.len());
        for edge in &node.edges {
            out.extend_from_slice(edge);
        }
    }
    Some(out)
}

pub(super) fn decode(bytes: &[u8]) -> Option<Vec<Node>> {
    let mut cursor = Cursor::new(bytes);
    if cursor.take(8)? != MAGIC {
        return None;
    }
    let count = cursor.count(RECORD)?;
    let mut nodes = Vec::with_capacity(count);
    for _ in 0..count {
        let id = cursor.array()?;
        let [root, live] = cursor.array::<2>()?;
        if root > 1 || live > 1 {
            return None;
        }
        let count = cursor.count(16)?;
        let mut edges = Vec::with_capacity(count);
        for _ in 0..count {
            edges.push(cursor.array()?);
        }
        nodes.push(Node {
            id,
            edges,
            root: root == 1,
            live: live == 1,
        });
    }
    cursor.remaining().is_empty().then_some(nodes)
}

#[cfg(test)]
mod tests;

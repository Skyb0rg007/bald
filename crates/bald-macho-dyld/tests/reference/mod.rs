// Frozen export trie implementation from 32e048aef.
use bald_macho_dyld::Export;
use bald_macho_types::{
    EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE, EXPORT_SYMBOL_FLAGS_KIND_REGULAR,
    EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL, EXPORT_SYMBOL_FLAGS_REEXPORT,
    EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION,
};
use rayon::prelude::*;
struct TrieNode<'a> {
    /// Terminal payload if a full export name ends at this node.
    terminal: Option<(u64, u64, &'a [u8])>, // (flags, addr)
    edges: Vec<(&'a [u8], usize)>, // (substring, child index)
    /// Byte offset of this node in the serialized blob (filled during layout).
    offset: usize,
}

pub fn encode_exports(exports: Vec<Export<'_>>) -> Vec<u8> {
    if exports.is_empty() {
        return Vec::new();
    }
    // By name through an inline key of its first 32 bytes, which settles
    // most comparisons without touching the name; then by position, so of
    // repeated names the last still wins below. Names hold no NUL, so the
    // key's zero padding orders a prefix first, as the bytes do.
    let prefix_key = |name: &[u8]| {
        let mut key = [0u8; 32];
        let length = name.len().min(32);
        key[..length].copy_from_slice(&name[..length]);
        (
            u128::from_be_bytes(key[..16].try_into().expect("16 bytes")),
            u128::from_be_bytes(key[16..].try_into().expect("16 bytes")),
        )
    };
    let mut order: Vec<((u128, u128), usize)> = (exports.par_iter().enumerate())
        .map(|(index, export)| (prefix_key(export.name), index))
        .collect();
    order.par_sort_unstable_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| {
                exports[a.1]
                    .name
                    .get(32..)
                    .cmp(&exports[b.1].name.get(32..))
            })
            .then(a.1.cmp(&b.1))
    });
    let sorted: Vec<&Export<'_>> = order.iter().map(|&(_, index)| &exports[index]).collect();
    let mut nodes = build_trie(&sorted);

    // Each pass sizes every node from the previous pass's child offsets,
    // then lays them out in order. Offsets only grow, and a pass that moves
    // none is a fixed point: every size agrees with the offsets it read.
    let mut sizes = vec![0usize; nodes.len()];
    let encoded_size = loop {
        sizes
            .par_iter_mut()
            .enumerate()
            .for_each(|(index, size)| *size = node_size(&nodes, index));
        let mut offset = 0usize;
        let mut changed = false;
        for (node, &size) in nodes.iter_mut().zip(&sizes) {
            if node.offset != offset {
                node.offset = offset;
                changed = true;
            }
            offset += size;
        }
        if !changed {
            break offset;
        }
    };
    // Nodes are laid out in index order, so runs of them serialize
    // independently and concatenate.
    const RUN: usize = 4096;
    let mut out = vec![0u8; encoded_size.next_multiple_of(8)];
    let mut pieces = Vec::with_capacity(nodes.len().div_ceil(RUN));
    let mut rest = &mut out[..encoded_size];
    for first in (0..nodes.len()).step_by(RUN) {
        let last = (first + RUN).min(nodes.len());
        let (piece, tail) = rest.split_at_mut(sizes[first..last].iter().sum());
        pieces.push((first..last, piece));
        rest = tail;
    }
    pieces.into_par_iter().for_each(|(range, piece)| {
        let mut at = 0;
        for index in range {
            serialize_node(&nodes, index, piece, &mut at);
        }
    });
    out
}

/// The trie over sorted exports, from each name's common prefix with the
/// one before it. The stack holds the path to the previous name's node; a
/// new name climbs it to its shared depth, splitting an edge if that depth
/// falls inside one, then hangs its remainder there. No label is copied.
fn build_trie<'a>(exports: &[&Export<'a>]) -> Vec<TrieNode<'a>> {
    let shared: Vec<usize> = (0..exports.len())
        .into_par_iter()
        .map(|index| {
            index.checked_sub(1).map_or(0, |previous| {
                common_prefix(exports[previous].name, exports[index].name)
            })
        })
        .collect();
    let empty = || TrieNode {
        terminal: None,
        edges: Vec::new(),
        offset: 0,
    };
    let mut nodes = Vec::with_capacity(exports.len() * 2);
    nodes.push(empty());
    // (node, depth) from the root down to the previous name's node.
    let mut path: Vec<(usize, usize)> = vec![(0, 0)];
    for (export, &common) in exports.iter().zip(&shared) {
        let name = export.name;
        let mut below = None;
        while path.last().is_some_and(|&(_, depth)| depth > common) {
            below = path.pop();
        }
        let &(parent, parent_depth) = path.last().expect("the root has depth zero");
        if parent_depth < common {
            // The shared depth falls inside the edge to `below`, which is the
            // parent's latest edge: split it there.
            let (child, child_depth) = below.expect("a deeper node was popped");
            let middle = nodes.len();
            nodes.push(TrieNode {
                terminal: None,
                edges: vec![(&name[common..common], child)],
                offset: 0,
            });
            let edge = nodes[parent].edges.last_mut().expect("the edge to split");
            let label = edge.0;
            *edge = (&label[..common - parent_depth], middle);
            nodes[middle].edges[0].0 = &label[common - parent_depth..child_depth - parent_depth];
            path.push((middle, common));
        }
        let &(node, depth) = path.last().expect("the root has depth zero");
        let node = if name.len() == depth {
            node
        } else {
            let leaf = nodes.len();
            nodes.push(empty());
            nodes[node].edges.push((&name[depth..], leaf));
            path.push((leaf, name.len()));
            leaf
        };
        let kind = if export.thread_local {
            EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL
        } else if export.absolute {
            EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE
        } else {
            EXPORT_SYMBOL_FLAGS_KIND_REGULAR
        };
        let flags = if export.weak {
            kind | EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION
        } else {
            kind
        } | if export.reexport.is_some() {
            EXPORT_SYMBOL_FLAGS_REEXPORT
        } else {
            0
        };
        nodes[node].terminal = Some((flags, export.addr, export.reexport.unwrap_or_default()));
    }
    nodes
}

/// The length of `a` and `b`'s common prefix, eight bytes at a time: Rust
/// names share hundreds of bytes with their neighbours.
fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let length = a.len().min(b.len());
    let mut at = 0;
    while at + 8 <= length {
        let x = u64::from_le_bytes(a[at..at + 8].try_into().expect("8 bytes"));
        let y = u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"));
        if x != y {
            return at + ((x ^ y).trailing_zeros() / 8) as usize;
        }
        at += 8;
    }
    at + (a[at..length].iter())
        .zip(&b[at..length])
        .take_while(|(x, y)| x == y)
        .count()
}

// Layout needs only ULEB widths; do not allocate an encoded buffer per field.
fn uleb_size(value: u64) -> usize {
    ((64 - value.leading_zeros()).max(1) as usize).div_ceil(7)
}

/// A re-export's terminal ends with the name it imports, empty for the
/// same name: just the terminating NUL.
fn terminal_size(terminal: Option<(u64, u64, &[u8])>) -> usize {
    terminal.map_or(0, |(flags, addr, import_name)| {
        uleb_size(flags)
            + uleb_size(addr)
            + if flags & EXPORT_SYMBOL_FLAGS_REEXPORT != 0 {
                import_name.len() + 1
            } else {
                0
            }
    })
}

fn node_size(nodes: &[TrieNode], i: usize) -> usize {
    let n = &nodes[i];
    let term = terminal_size(n.terminal);
    uleb_size(term as u64)
        + term
        + 1
        + n.edges
            .iter()
            .map(|(edge, child)| edge.len() + 1 + uleb_size(nodes[*child].offset as u64))
            .sum::<usize>()
}

/// Write node `i` at `out[*at..]`, which the layout sized for it exactly.
fn serialize_node(nodes: &[TrieNode], i: usize, out: &mut [u8], at: &mut usize) {
    fn put_uleb(out: &mut [u8], at: &mut usize, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out[*at] = byte;
                *at += 1;
                return;
            }
            out[*at] = byte | 0x80;
            *at += 1;
        }
    }
    let n = &nodes[i];
    put_uleb(out, at, terminal_size(n.terminal) as u64);
    if let Some((flags, addr, import_name)) = n.terminal {
        put_uleb(out, at, flags);
        put_uleb(out, at, addr);
        if flags & EXPORT_SYMBOL_FLAGS_REEXPORT != 0 {
            out[*at..*at + import_name.len()].copy_from_slice(import_name);
            *at += import_name.len();
            out[*at] = 0;
            *at += 1;
        }
    }
    out[*at] = n.edges.len() as u8;
    *at += 1;
    for (edge, child) in &n.edges {
        out[*at..*at + edge.len()].copy_from_slice(edge);
        *at += edge.len() + 1;
        put_uleb(out, at, nodes[*child].offset as u64);
    }
}

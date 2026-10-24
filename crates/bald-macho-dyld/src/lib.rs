//! Encoders for the `LC_DYLD_INFO` metadata streams: ULEB/SLEB integers, the
//! rebase opcode program, the bind opcode program, and the export trie. dyld
//! interprets these at load time to slide internal pointers (rebase), resolve
//! imports (bind), and answer `dlsym`/two-level lookups (exports).

use bald_binary_write::{write_sleb128 as sleb, write_uleb128 as uleb};
use bald_macho_chain_encoding::{Auth, DiagnosticResult, unsupported};
use bald_macho_ids::{DylibOrdinal, OutputSegmentId};
use bald_macho_types::{
    BIND_OPCODE_DO_BIND, BIND_OPCODE_DONE, BIND_OPCODE_SET_ADDEND_SLEB,
    BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB, BIND_OPCODE_SET_DYLIB_SPECIAL_IMM,
    BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM,
    BIND_OPCODE_SET_TYPE_IMM, BIND_SYMBOL_FLAGS_NON_WEAK_DEFINITION, BIND_TYPE_POINTER,
    EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE, EXPORT_SYMBOL_FLAGS_KIND_REGULAR,
    EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL, EXPORT_SYMBOL_FLAGS_REEXPORT,
    EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION, REBASE_OPCODE_DO_REBASE_IMM_TIMES,
    REBASE_OPCODE_DO_REBASE_ULEB_TIMES, REBASE_OPCODE_DONE,
    REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, REBASE_OPCODE_SET_TYPE_IMM, REBASE_TYPE_POINTER,
};
use rayon::prelude::*;

/// One pointer-sized location to rebase (slide by the load bias).
#[derive(Clone)]
pub struct Rebase {
    /// Output segment index (0-based, in load-command emission order).
    pub seg: OutputSegmentId,
    /// Offset of the pointer within that segment.
    pub seg_off: u64,
    /// arm64e: how dyld must sign the pointer it writes here.
    pub auth: Option<Auth>,
}

/// `opcode` naming segment `seg` in its 4-bit immediate, which reaches
/// only the first 16 segments.
fn with_segment(opcode: u8, seg: OutputSegmentId) -> DiagnosticResult<u8> {
    let raw = seg.raw();
    if raw > 0x0f {
        return Err(unsupported(format!(
            "a pointer in segment {raw} needs a rebase or bind, but the classic dyld \
             opcodes name only segments 0 to 15; target a release with chained fixups"
        )));
    }
    Ok(opcode | raw)
}

/// Encode a rebase opcode stream for a set of pointer locations. All are
/// REBASE_TYPE_POINTER; sort by (seg, offset) and count consecutive pointers.
pub fn encode_rebase(mut rebases: Vec<Rebase>) -> DiagnosticResult<Vec<u8>> {
    let mut out = Vec::new();
    if rebases.is_empty() {
        return Ok(out);
    }
    rebases.sort_by_key(|r| (r.seg, r.seg_off));
    out.push(REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER);
    let first = &rebases[0];
    let mut segment_opcode = with_segment(REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, first.seg)?;
    out.push(segment_opcode);
    uleb(&mut out, first.seg_off);
    let mut cur_seg = first.seg;
    let mut cur_off = first.seg_off + 8;
    let mut pending = 1u64;
    for r in &rebases[1..] {
        if r.seg != cur_seg || r.seg_off != cur_off {
            if r.seg != cur_seg {
                segment_opcode = with_segment(REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, r.seg)?;
                cur_seg = r.seg;
            }
            if pending <= 15 {
                // One append for the run and the next location's opcode.
                out.extend_from_slice(&[
                    REBASE_OPCODE_DO_REBASE_IMM_TIMES | pending as u8,
                    segment_opcode,
                ]);
            } else {
                rebase_run(&mut out, pending);
                out.push(segment_opcode);
            }
            uleb(&mut out, r.seg_off);
            cur_off = r.seg_off;
            pending = 0;
        }
        pending += 1;
        cur_off += 8;
    }
    rebase_run(&mut out, pending);
    out.push(REBASE_OPCODE_DONE);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    Ok(out)
}

#[inline]
fn rebase_run(out: &mut Vec<u8>, count: u64) {
    let opcode = if count <= 15 {
        REBASE_OPCODE_DO_REBASE_IMM_TIMES | count as u8
    } else {
        REBASE_OPCODE_DO_REBASE_ULEB_TIMES
    };
    out.push(opcode);
    if count > 15 {
        uleb(out, count);
    }
}

/// One imported symbol to bind at a pointer location.
#[derive(Clone)]
pub struct Bind {
    pub seg: OutputSegmentId,
    pub seg_off: u64,
    pub dylib_ordinal: DylibOrdinal,
    pub name: Vec<u8>,
    pub addend: i64,
    pub weak: bool,
    /// arm64e: how dyld must sign the bound pointer.
    pub auth: Option<Auth>,
}

/// Encode a bind opcode stream (non-lazy binds; one DO_BIND per location).
pub fn encode_bind(binds: &[Bind]) -> DiagnosticResult<Vec<u8>> {
    let mut out = Vec::new();
    if binds.is_empty() {
        return Ok(out);
    }
    out.push(BIND_OPCODE_SET_TYPE_IMM | BIND_TYPE_POINTER);
    let mut cur_ord = None;
    let mut cur_addend = 0i64;
    for b in binds {
        if Some(b.dylib_ordinal) != cur_ord {
            if !b.dylib_ordinal.is_special() {
                out.push(BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB);
                uleb(
                    &mut out,
                    u64::try_from(b.dylib_ordinal.raw())
                        .expect("non-special Mach-O dylib ordinal is nonnegative"),
                );
            } else {
                out.push(
                    BIND_OPCODE_SET_DYLIB_SPECIAL_IMM
                        | (b.dylib_ordinal.raw().to_le_bytes()[0] & 0x0f),
                );
            }
            cur_ord = Some(b.dylib_ordinal);
        }
        let flags = if b.weak { 0x01 } else { 0x00 };
        out.push(BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM | flags);
        out.extend_from_slice(&b.name);
        out.push(0);
        if b.addend != cur_addend {
            out.push(BIND_OPCODE_SET_ADDEND_SLEB);
            sleb(&mut out, b.addend);
            cur_addend = b.addend;
        }
        out.push(with_segment(
            BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
            b.seg,
        )?);
        uleb(&mut out, b.seg_off);
        out.push(BIND_OPCODE_DO_BIND);
    }
    out.push(BIND_OPCODE_DONE);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    Ok(out)
}

/// One location holding a pointer to a weak definition that dyld must
/// re-resolve to the definition every loaded image agrees on (coalescing).
pub struct WeakBind {
    pub seg: OutputSegmentId,
    pub seg_off: u64,
    pub name: Vec<u8>,
    pub addend: i64,
    /// Chained arm64e weak lookups must retain the pointer's signing scheme.
    pub auth: Option<Auth>,
}

/// Encode the weak-bind opcode stream. dyld merges the streams of all images
/// by symbol name, so bindings and strong-definition notifications share
/// one name order. Notifications have no location to bind.
pub fn encode_weak_bind(
    mut binds: Vec<WeakBind>,
    strong_definitions: &[&[u8]],
) -> DiagnosticResult<Vec<u8>> {
    let mut out = Vec::new();
    if binds.is_empty() && strong_definitions.is_empty() {
        return Ok(out);
    }
    let mut strong = strong_definitions.to_vec();
    strong.sort_unstable();
    strong.dedup();
    let mut strong = strong.into_iter().peekable();
    binds.sort_by(|a, b| (&a.name, a.seg, a.seg_off).cmp(&(&b.name, b.seg, b.seg_off)));
    if !binds.is_empty() {
        out.push(BIND_OPCODE_SET_TYPE_IMM | BIND_TYPE_POINTER);
    }
    let mut current: Option<&[u8]> = None;
    let mut addend = 0i64;
    for bind in &binds {
        while strong
            .peek()
            .is_some_and(|name| *name < bind.name.as_slice())
        {
            write_weak_symbol(&mut out, strong.next().unwrap(), true);
        }
        if current != Some(bind.name.as_slice()) {
            let non_weak = strong
                .peek()
                .is_some_and(|name| *name == bind.name.as_slice());
            if non_weak {
                strong.next();
            }
            write_weak_symbol(&mut out, &bind.name, non_weak);
            current = Some(bind.name.as_slice());
        }
        if bind.addend != addend {
            out.push(BIND_OPCODE_SET_ADDEND_SLEB);
            sleb(&mut out, bind.addend);
            addend = bind.addend;
        }
        out.push(with_segment(
            BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
            bind.seg,
        )?);
        uleb(&mut out, bind.seg_off);
        out.push(BIND_OPCODE_DO_BIND);
    }
    for name in strong {
        write_weak_symbol(&mut out, name, true);
    }
    out.push(BIND_OPCODE_DONE);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    Ok(out)
}

fn write_weak_symbol(out: &mut Vec<u8>, name: &[u8], non_weak: bool) {
    out.push(
        BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM
            | if non_weak {
                BIND_SYMBOL_FLAGS_NON_WEAK_DEFINITION
            } else {
                0
            },
    );
    out.extend_from_slice(name);
    out.push(0);
}

/// A symbol to export: name and its address relative to the image base.
pub struct Export<'a> {
    pub name: &'a [u8],
    pub addr: u64,
    pub weak: bool,
    /// A thread-local variable's descriptor, which dyld binds differently.
    pub thread_local: bool,
    /// An `N_ABS` symbol, whose `addr` is its value less the image base.
    pub absolute: bool,
    /// Re-export import name, empty when unchanged. `addr` is the source
    /// dylib's ordinal; a nonempty name implements a renamed `-alias`.
    pub reexport: Option<&'a [u8]>,
}

// --- Export trie -----------------------------------------------------------
//
// The trie is a prefix tree over export names. Each node optionally carries
// terminal info (flags + address ULEB for names that end there) and a list of
// (edge-substring, child-node-offset) branches. Offsets are absolute within
// the trie blob, so we serialize to a fixed point: node sizes depend on child
// offset ULEB widths, which depend on node sizes.

struct TrieNode<'a> {
    /// Terminal payload if a full export name ends at this node.
    terminal: Option<(u64, u64, &'a [u8])>, // (flags, addr)
    edges: Vec<(&'a [u8], usize)>, // (substring, child index)
    /// Byte offset of this node in the serialized blob (filled during layout).
    offset: usize,
}

struct NodeSize {
    fixed: usize,
    total: usize,
}

pub fn encode_exports_reusing(
    exports: Vec<Export<'_>>,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Vec<u8> {
    let Some(session) = reuse else {
        return encode_exports(exports);
    };
    let mut key = bald_relink_reuse::Key::default();
    key.bytes(b"macho-export-trie-v1");
    key.word(exports.len() as u64);
    for export in &exports {
        key.bytes(export.name);
        key.word(export.addr);
        key.word(u64::from(export.weak));
        key.word(u64::from(export.thread_local));
        key.word(u64::from(export.absolute));
        key.word(u64::from(export.reexport.is_some()));
        if let Some(name) = export.reexport {
            key.bytes(name);
        }
    }
    session
        .generate("export-metadata", key.finish(), || {
            Ok::<_, std::convert::Infallible>(encode_exports(exports))
        })
        .unwrap()
        .to_vec()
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

    // Only child-offset widths vary during layout. Cache terminal and edge
    // label sizes once instead of recomputing them on every fixed-point pass.
    let size_of = |node: &TrieNode<'_>| NodeSize {
        fixed: fixed_node_size(node),
        total: 0,
    };
    let mut sizes: Vec<NodeSize> = if nodes.len() < RUN {
        nodes.iter().map(size_of).collect()
    } else {
        nodes.par_iter().map(size_of).collect()
    };

    // Each pass sizes every node from the previous pass's child offsets,
    // then lays them out in order. Offsets only grow, and a pass that moves
    // none is a fixed point: every size agrees with the offsets it read.
    let encoded_size = loop {
        sizes
            .par_iter_mut()
            .enumerate()
            .for_each(|(index, size)| size.total = node_size(&nodes, index, size.fixed));
        let mut offset = 0usize;
        let mut changed = false;
        for (node, size) in nodes.iter_mut().zip(&sizes) {
            if node.offset != offset {
                node.offset = offset;
                changed = true;
            }
            offset += size.total;
        }
        if !changed {
            break offset;
        }
    };
    drop(sizes);
    // Nodes are laid out in index order, so runs of them serialize
    // independently and concatenate.
    const RUN: usize = 4096;
    let mut out = vec![0u8; encoded_size.next_multiple_of(8)];
    let mut pieces = Vec::with_capacity(nodes.len().div_ceil(RUN));
    let mut rest = &mut out[..encoded_size];
    for first in (0..nodes.len()).step_by(RUN) {
        let last = (first + RUN).min(nodes.len());
        let end = nodes.get(last).map_or(encoded_size, |node| node.offset);
        let (piece, tail) = rest.split_at_mut(end - nodes[first].offset);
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

fn fixed_node_size(n: &TrieNode<'_>) -> usize {
    let term = terminal_size(n.terminal);
    uleb_size(term as u64)
        + term
        + 1
        + n.edges
            .iter()
            .map(|(edge, _)| edge.len() + 1)
            .sum::<usize>()
}

fn node_size(nodes: &[TrieNode], i: usize, fixed: usize) -> usize {
    fixed
        + nodes[i]
            .edges
            .iter()
            .map(|(_, child)| uleb_size(nodes[*child].offset as u64))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uleb_roundtrip() {
        for v in [0u64, 1, 127, 128, 255, 16384, 0x1_0000_0000] {
            let mut b = Vec::new();
            uleb(&mut b, v);
            // decode
            let mut got = 0u64;
            let mut shift = 0;
            for &byte in &b {
                got |= ((byte & 0x7f) as u64) << shift;
                shift += 7;
                if byte & 0x80 == 0 {
                    break;
                }
            }
            assert_eq!(got, v);
        }
    }

    #[test]
    fn export_trie_nonempty_and_padded() {
        let blob = encode_exports(vec![
            Export {
                name: b"_foo",
                addr: 0x1000,
                weak: false,
                thread_local: false,
                absolute: false,
                reexport: None,
            },
            Export {
                name: b"_foobar",
                addr: 0x2000,
                weak: false,
                thread_local: false,
                absolute: false,
                reexport: None,
            },
            Export {
                name: b"_baz",
                addr: 0x3000,
                weak: false,
                thread_local: false,
                absolute: false,
                reexport: None,
            },
        ]);
        assert!(!blob.is_empty());
        assert_eq!(blob.len() % 8, 0);
    }

    fn decode_trie(blob: &[u8]) -> Vec<(Vec<u8>, u64, u64)> {
        fn read(blob: &[u8], pos: &mut usize) -> u64 {
            let (mut value, mut shift) = (0u64, 0);
            loop {
                let byte = blob[*pos];
                *pos += 1;
                value |= u64::from(byte & 0x7f) << shift;
                shift += 7;
                if byte & 0x80 == 0 {
                    return value;
                }
            }
        }
        fn walk(
            blob: &[u8],
            node: usize,
            prefix: &mut Vec<u8>,
            out: &mut Vec<(Vec<u8>, u64, u64)>,
        ) {
            let mut pos = node;
            let size = read(blob, &mut pos) as usize;
            let after = pos + size;
            if size > 0 {
                let flags = read(blob, &mut pos);
                let addr = read(blob, &mut pos);
                out.push((prefix.clone(), flags, addr));
            }
            pos = after;
            let children = blob[pos];
            pos += 1;
            for _ in 0..children {
                let len = blob[pos..].iter().position(|&b| b == 0).unwrap();
                let keep = prefix.len();
                prefix.extend_from_slice(&blob[pos..pos + len]);
                pos += len + 1;
                let child = read(blob, &mut pos) as usize;
                walk(blob, child, prefix, out);
                prefix.truncate(keep);
            }
        }
        let mut out = Vec::new();
        walk(blob, 0, &mut Vec::new(), &mut out);
        out
    }

    #[test]
    fn common_prefix_matches_a_bytewise_scan() {
        let names: &[&[u8]] = &[
            b"",
            b"a",
            b"abcdefgh",
            b"abcdefghi",
            b"abcdefgX",
            b"abcdefghijklmnopq",
            b"abcdefghijklmnoZ",
        ];
        for a in names {
            for b in names {
                let slow = a.iter().zip(*b).take_while(|(x, y)| x == y).count();
                assert_eq!(common_prefix(a, b), slow, "{a:?} {b:?}");
            }
        }
    }

    /// Every name decodes to its own flags and address, including names that
    /// are prefixes of others and a repeated name, whose last entry wins.
    #[test]
    fn export_trie_round_trips() {
        let names: &[&[u8]] = &[
            b"_a",
            b"_ab",
            b"_abc",
            b"_abd",
            b"_b",
            b"_ba",
            b"__mh_execute_header",
            b"_",
            b"_ab",
        ];
        let exports = names
            .iter()
            .enumerate()
            .map(|(index, name)| Export {
                name,
                addr: 0x100 * index as u64 + 0x4000,
                weak: index % 3 == 0,
                thread_local: false,
                absolute: false,
                reexport: None,
            })
            .collect();
        let mut decoded = decode_trie(&encode_exports(exports));
        decoded.sort();
        let mut expected: Vec<(Vec<u8>, u64, u64)> = names
            .iter()
            .enumerate()
            .filter(|&(index, name)| !names[index + 1..].contains(name))
            .map(|(index, name)| {
                let flags = if index % 3 == 0 {
                    EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION
                } else {
                    EXPORT_SYMBOL_FLAGS_KIND_REGULAR
                };
                (name.to_vec(), flags, 0x100 * index as u64 + 0x4000)
            })
            .collect();
        expected.sort();
        assert_eq!(decoded, expected);
    }
}

/// `LC_FUNCTION_STARTS`: ULEB128 deltas between function addresses.
///
/// Each value is the distance from the previous function start, the first
/// being the distance from the image base; a zero terminates the list and the
/// blob is padded. Crash reporters and debuggers use it to attribute an
/// address to a function in a STRIPPED image, where the symbol table is gone.
///
/// `addrs` are image-relative offsets; they are sorted and deduplicated here,
/// so callers may pass them in any order.
pub fn encode_function_starts(mut addrs: Vec<u64>) -> Vec<u8> {
    addrs.sort_unstable();
    addrs.dedup();
    if addrs.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(addrs.len() + 8);
    let mut prev = 0u64;
    for a in addrs {
        // A delta of 0 would terminate the list, which is why duplicates are
        // removed above rather than encoded.
        uleb(&mut out, a - prev);
        prev = a;
    }
    out.push(0);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out
}

#[cfg(test)]
mod function_starts_tests {
    use super::encode_function_starts;

    fn decode(b: &[u8]) -> Vec<u64> {
        let (mut i, mut addr, mut out) = (0usize, 0u64, Vec::new());
        while i < b.len() {
            let (mut v, mut sh) = (0u64, 0u32);
            loop {
                let c = b[i];
                i += 1;
                v |= ((c & 0x7f) as u64) << sh;
                sh += 7;
                if c & 0x80 == 0 {
                    break;
                }
            }
            if v == 0 {
                break;
            }
            addr += v;
            out.push(addr);
        }
        out
    }

    /// The exact blob ld64 produced for a hello-world with one function at
    /// image offset 0x460: `e0 08 00` then padding to 8 bytes.
    #[test]
    fn matches_ld64_for_a_single_function() {
        let b = encode_function_starts(vec![0x460]);
        assert_eq!(b.len(), 8, "padded to 8");
        assert_eq!(&b[..3], &[0xe0, 0x08, 0x00]);
        assert_eq!(decode(&b), vec![0x460]);
    }

    /// Deltas, not absolutes — and unsorted or duplicated input must not
    /// produce a zero delta, which would silently truncate the list.
    #[test]
    fn sorts_dedups_and_round_trips() {
        let b = encode_function_starts(vec![0x800, 0x100, 0x800, 0x4000, 0x100]);
        assert_eq!(decode(&b), vec![0x100, 0x800, 0x4000]);
    }

    #[test]
    fn empty_input_emits_nothing() {
        assert!(encode_function_starts(Vec::new()).is_empty());
    }
}

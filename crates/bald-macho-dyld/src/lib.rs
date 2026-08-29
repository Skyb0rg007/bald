//! Encoders for the `LC_DYLD_INFO` metadata streams: ULEB/SLEB integers, the
//! rebase opcode program, the bind opcode program, and the export trie. dyld
//! interprets these at load time to slide internal pointers (rebase), resolve
//! imports (bind), and answer `dlsym`/two-level lookups (exports).

use bald_macho::{
    BIND_OPCODE_DO_BIND, BIND_OPCODE_DONE, BIND_OPCODE_SET_ADDEND_SLEB,
    BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB, BIND_OPCODE_SET_DYLIB_SPECIAL_IMM,
    BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM,
    BIND_OPCODE_SET_TYPE_IMM, BIND_TYPE_POINTER, EXPORT_SYMBOL_FLAGS_KIND_REGULAR,
    EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION, REBASE_OPCODE_DO_REBASE_IMM_TIMES, REBASE_OPCODE_DONE,
    REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, REBASE_OPCODE_SET_TYPE_IMM, REBASE_TYPE_POINTER,
};
use bald_macho_chained as chained;
use bald_macho_ids::{DylibOrdinal, OutputSegmentId};

pub fn uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

pub fn sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

/// One pointer-sized location to rebase (slide by the load bias).
#[derive(Clone)]
pub struct Rebase {
    /// Output segment index (0-based, in load-command emission order).
    pub seg: OutputSegmentId,
    /// Offset of the pointer within that segment.
    pub seg_off: u64,
    /// arm64e: how dyld must sign the pointer it writes here.
    pub auth: Option<chained::Auth>,
}

/// Encode a rebase opcode stream for a set of pointer locations. All are
/// REBASE_TYPE_POINTER; we sort by (seg, offset) and emit one run.
pub fn encode_rebase(mut rebases: Vec<Rebase>) -> Vec<u8> {
    let mut out = Vec::new();
    if rebases.is_empty() {
        return out;
    }
    rebases.sort_by_key(|r| (r.seg, r.seg_off));
    out.push(REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER);
    let mut cur_seg = None;
    let mut cur_off = 0u64;
    for r in &rebases {
        if Some(r.seg) != cur_seg || r.seg_off != cur_off {
            out.push(REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | r.seg.raw());
            uleb(&mut out, r.seg_off);
            cur_seg = Some(r.seg);
            cur_off = r.seg_off;
        }
        // One 8-byte pointer; DO_REBASE advances the location by a pointer.
        out.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);
        cur_off += 8;
    }
    out.push(REBASE_OPCODE_DONE);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out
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
    pub auth: Option<chained::Auth>,
}

/// Encode a bind opcode stream (non-lazy binds; one DO_BIND per location).
pub fn encode_bind(binds: &[Bind]) -> Vec<u8> {
    let mut out = Vec::new();
    if binds.is_empty() {
        return out;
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
        out.push(BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | b.seg.raw());
        uleb(&mut out, b.seg_off);
        out.push(BIND_OPCODE_DO_BIND);
    }
    out.push(BIND_OPCODE_DONE);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out
}

/// A symbol to export: name and its address relative to the image base.
pub struct Export {
    pub name: Vec<u8>,
    pub addr: u64,
    pub weak: bool,
}

// --- Export trie -----------------------------------------------------------
//
// The trie is a prefix tree over export names. Each node optionally carries
// terminal info (flags + address ULEB for names that end there) and a list of
// (edge-substring, child-node-offset) branches. Offsets are absolute within
// the trie blob, so we serialize to a fixed point: node sizes depend on child
// offset ULEB widths, which depend on node sizes.

struct TrieNode {
    /// Terminal payload if a full export name ends at this node.
    terminal: Option<(u64, u64)>, // (flags, addr)
    edges: Vec<(Vec<u8>, usize)>, // (substring, child index)
    /// Byte offset of this node in the serialized blob (filled during layout).
    offset: usize,
}

pub fn encode_exports(mut exports: Vec<Export>) -> Vec<u8> {
    if exports.is_empty() {
        return Vec::new();
    }
    exports.sort_by(|a, b| a.name.cmp(&b.name));

    // Build the trie.
    let mut nodes: Vec<TrieNode> = vec![TrieNode {
        terminal: None,
        edges: Vec::new(),
        offset: 0,
    }];
    for e in &exports {
        insert(&mut nodes, 0, &e.name, e);
    }

    // Iteratively assign offsets until the total size stabilizes.
    let mut sizes = vec![0usize; nodes.len()];
    loop {
        let mut offset = 0usize;
        let mut changed = false;
        // Assign offsets in node order.
        for i in 0..nodes.len() {
            if nodes[i].offset != offset {
                nodes[i].offset = offset;
                changed = true;
            }
            offset += node_size(&nodes, i);
        }
        // Recompute sizes for convergence check.
        let mut stable = true;
        for (i, sz) in sizes.iter_mut().enumerate() {
            let s = node_size(&nodes, i);
            if *sz != s {
                *sz = s;
                stable = false;
            }
        }
        if !changed && stable {
            break;
        }
    }

    // Serialize.
    let mut out = Vec::new();
    for i in 0..nodes.len() {
        serialize_node(&nodes, i, &mut out);
    }
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out
}

fn insert(nodes: &mut Vec<TrieNode>, node: usize, label: &[u8], e: &Export) {
    if label.is_empty() {
        let flags = if e.weak {
            EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION
        } else {
            EXPORT_SYMBOL_FLAGS_KIND_REGULAR
        };
        nodes[node].terminal = Some((flags, e.addr));
        return;
    }
    // Find an existing edge sharing a prefix with `label`.
    for ei in 0..nodes[node].edges.len() {
        let (edge, child) = {
            let (edge, child) = &nodes[node].edges[ei];
            (edge.clone(), *child)
        };
        let common = edge.iter().zip(label).take_while(|(a, b)| a == b).count();
        if common == 0 {
            continue;
        }
        if common == edge.len() {
            // Full edge matched; descend.
            insert(nodes, child, &label[common..], e);
            return;
        }
        // Split the edge at `common`.
        let mid = TrieNode {
            terminal: None,
            edges: vec![(edge[common..].to_vec(), child)],
            offset: 0,
        };
        let mid_idx = nodes.len();
        nodes.push(mid);
        nodes[node].edges[ei] = (edge[..common].to_vec(), mid_idx);
        insert(nodes, mid_idx, &label[common..], e);
        return;
    }
    // No shared prefix: new leaf edge.
    let leaf = TrieNode {
        terminal: None,
        edges: Vec::new(),
        offset: 0,
    };
    let leaf_idx = nodes.len();
    nodes.push(leaf);
    nodes[node].edges.push((label.to_vec(), leaf_idx));
    insert(nodes, leaf_idx, &[], e);
}

fn node_size(nodes: &[TrieNode], i: usize) -> usize {
    let n = &nodes[i];
    let mut sz = 0usize;
    // terminal_size (ULEB) + terminal payload
    let mut term = Vec::new();
    if let Some((flags, addr)) = n.terminal {
        uleb(&mut term, flags);
        uleb(&mut term, addr);
    }
    let mut t = Vec::new();
    uleb(&mut t, term.len() as u64);
    sz += t.len() + term.len();
    // child count (1 byte)
    sz += 1;
    for (edge, child) in &n.edges {
        sz += edge.len() + 1; // NUL-terminated substring
        let mut o = Vec::new();
        uleb(&mut o, nodes[*child].offset as u64);
        sz += o.len();
    }
    sz
}

fn serialize_node(nodes: &[TrieNode], i: usize, out: &mut Vec<u8>) {
    let n = &nodes[i];
    let mut term = Vec::new();
    if let Some((flags, addr)) = n.terminal {
        uleb(&mut term, flags);
        uleb(&mut term, addr);
    }
    uleb(out, term.len() as u64);
    out.extend_from_slice(&term);
    out.push(n.edges.len() as u8);
    for (edge, child) in &n.edges {
        out.extend_from_slice(edge);
        out.push(0);
        uleb(out, nodes[*child].offset as u64);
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
                name: b"_foo".to_vec(),
                addr: 0x1000,
                weak: false,
            },
            Export {
                name: b"_foobar".to_vec(),
                addr: 0x2000,
                weak: false,
            },
            Export {
                name: b"_baz".to_vec(),
                addr: 0x3000,
                weak: false,
            },
        ]);
        assert!(!blob.is_empty());
        assert_eq!(blob.len() % 8, 0);
    }
}

/// `LC_FUNCTION_STARTS`: ULEB128 deltas between function addresses.
///
/// Each value is the distance from the previous function start, the first
/// being the distance from the image base; a zero terminates the list and the
/// blob is padded. Crash reporters and debuggers use it to attribute an
/// address to a function in a STRIPPED image, where the symbol table is gone —
/// which is exactly the situation bald's own crash reports were in while the
/// Mach-O bugs of rounds 149-152 were being chased.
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

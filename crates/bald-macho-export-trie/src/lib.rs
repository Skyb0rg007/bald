//! Byte-preserving binary Mach-O export trie traversal.
use anyhow::{Context, Result, bail};
use bald_error::implementation::integer_context as int_context;
use bald_macho_types::EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION;

/// An export trie's names, and separately those that are weak definitions.
#[derive(Debug, Default, PartialEq)]
pub struct TrieNames {
    pub all: Vec<Vec<u8>>,
    pub weak: Vec<Vec<u8>>,
    pub tlv: Vec<Vec<u8>>,
}

struct Frame {
    cursor: usize,
    prefix_len: usize,
    // Mach-O load-command trie sizes are u32. Packing this with the child
    // count retains the original 24-byte traversal frame on 64-bit hosts.
    node: u32,
    remaining: u8,
}

#[inline]
fn read_uleb(blob: &[u8], pos: &mut usize) -> Result<u64> {
    if let Some(&byte) = blob.get(*pos)
        && byte < 0x80
    {
        *pos += 1;
        return Ok(u64::from(byte));
    }
    bald_binary_read::leb128::read_uleb128(blob, pos).map_err(|error| match error {
        bald_binary_read::leb128::Leb128Error::Truncated => anyhow::anyhow!("truncated ULEB"),
        bald_binary_read::leb128::Leb128Error::Overflow
        | bald_binary_read::leb128::Leb128Error::TooLong => anyhow::anyhow!("overflowing ULEB"),
    })
}

struct Expansion {
    visits: usize,
    limit: usize,
    names: usize,
    bytes: usize,
}
impl Expansion {
    #[cold]
    #[inline(never)]
    fn revisit(
        &mut self,
        blob: &[u8],
        node: usize,
        ancestors: &[Frame],
        prefix_len: usize,
    ) -> Result<()> {
        // Charge the ancestor comparisons as work, not just the node visit:
        // a deeply shared DAG must not turn the rare scan into quadratic work.
        self.visits = self.visits.saturating_add(ancestors.len() + 1);
        if self.visits > self.limit {
            bail!("export trie expands to too many node visits");
        }
        if ancestors.iter().any(|frame| frame.node as usize == node) {
            bail!("export trie contains an ancestor cycle at {node:#x}");
        }
        let mut cursor = node;
        if read_uleb(blob, &mut cursor)? != 0 {
            self.export(prefix_len)?;
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn export(&mut self, length: usize) -> Result<()> {
        self.names += 1;
        self.bytes = self.bytes.saturating_add(length);
        if self.bytes > (64 << 20) || self.names > (1 << 20) {
            bail!("export trie expands to too many exported names");
        }
        Ok(())
    }
}

pub fn decode(blob: &[u8]) -> Result<TrieNames> {
    let mut out = TrieNames::default();
    // Retain the original fast path for unshared encodings. A revisit checks
    // the active frame stack before accepting a completed shared node.
    let mut visited = vec![false; blob.len()];
    let mut expansion = Expansion {
        visits: 0,
        limit: blob.len().saturating_mul(1024).min(1 << 24),
        names: 0,
        bytes: 0,
    };
    let mut pending = Vec::<Frame>::new();
    let mut prefix = Vec::new();
    let mut node = 0;
    loop {
        if pending.len() > 4096 {
            bail!("export trie exceeds maximum depth");
        }
        let Some(was_visited) = visited.get_mut(node) else {
            bail!("export-trie child offset {node:#x} is out of range");
        };
        if *was_visited {
            expansion.revisit(blob, node, &pending, prefix.len())?;
        } else {
            *was_visited = true;
        }
        let mut pos = node;
        let term_size = usize::try_from(read_uleb(blob, &mut pos)?)
            .map_err(|e| int_context(e, "export-trie terminal size exceeds memory"))?;
        let after_term = pos
            .checked_add(term_size)
            .filter(|&end| end <= blob.len())
            .context("export-trie terminal extends past end of data")?;
        if term_size > 0 {
            let terminal = &blob[pos..after_term];
            let mut cursor = 0;
            let flags = read_uleb(terminal, &mut cursor)?;
            read_uleb(terminal, &mut cursor)?; // address, or re-export ordinal
            if flags & 0x08 != 0 {
                let length = memchr::memchr(0, &terminal[cursor..])
                    .context("unterminated export-trie import name")?;
                cursor += length + 1;
            } else if flags & 0x10 != 0 {
                read_uleb(terminal, &mut cursor)?; // resolver address
            }
            if cursor != terminal.len() {
                bail!("unexpected trailing export-trie terminal data");
            }
            if flags & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION != 0 {
                out.weak.push(prefix.clone());
            }
            if flags & 3 == 1 {
                out.tlv.push(prefix.clone());
            }
            out.all.push(prefix.clone());
        }
        let child_count = *blob
            .get(after_term)
            .context("export-trie node is missing its child count")?;
        if child_count != 0 {
            pending.push(Frame {
                node: u32::try_from(node)
                    .map_err(|e| int_context(e, "export-trie node offset exceeds u32"))?,
                cursor: after_term + 1,
                remaining: child_count,
                prefix_len: prefix.len(),
            });
        }
        // Reuse one name buffer while visiting children in encoded order.
        // Frames keep siblings' cursors without copying their prefixes.
        loop {
            let Some(frame) = pending.last_mut() else {
                return Ok(out);
            };
            if frame.remaining == 0 {
                pending.pop();
                continue;
            }
            prefix.truncate(frame.prefix_len);
            frame.remaining -= 1;
            let start = frame.cursor;
            let length =
                memchr::memchr(0, &blob[start..]).context("unterminated export-trie edge")?;
            frame.cursor += length + 1;
            node = usize::try_from(read_uleb(blob, &mut frame.cursor)?)
                .map_err(|e| int_context(e, "export-trie child offset exceeds memory"))?;
            prefix.extend_from_slice(&blob[start..start + length]);
            break;
        }
    }
}

#[cfg(test)]
mod export_trie_tests {
    use super::decode as decode_export_trie;

    #[test]
    fn decodes_export_names() {
        // Root: one `_foo` edge to a terminal leaf at offset 8.
        let blob = [0, 1, b'_', b'f', b'o', b'o', 0, 8, 2, 0, 1, 0];
        assert_eq!(decode_export_trie(&blob).unwrap().all, [b"_foo".to_vec()]);
    }

    #[test]
    fn rejects_truncated_uleb() {
        assert!(decode_export_trie(&[0x80]).is_err());
    }

    #[test]
    fn rejects_overflowing_uleb() {
        assert!(decode_export_trie(&[0x81; 11]).is_err());
    }

    #[test]
    fn rejects_unterminated_edge() {
        assert!(decode_export_trie(&[0, 1, b'x']).is_err());
    }

    #[test]
    fn rejects_cycles() {
        assert!(decode_export_trie(&[0, 1, b'x', 0, 0]).is_err());
    }
    #[test]
    fn shared_terminal_and_subtree_preserve_every_prefix() {
        for subtree in [false, true] {
            let mut blob = vec![
                0, 2, b'_', b'f', b'o', b'o', 0, 14, b'_', b'b', b'a', b'r', 0, 14,
            ];
            if subtree {
                blob.extend_from_slice(&[0, 1, b'T', b'a', b'i', b'l', 0, 22]);
            }
            // Weak TLV terminal, followed by its child count.
            blob.extend_from_slice(&[2, 5, 0, 0]);
            let out = decode_export_trie(&blob).unwrap();
            let suffix = if subtree { "Tail" } else { "" };
            let expected = [
                format!("_foo{suffix}").into_bytes(),
                format!("_bar{suffix}").into_bytes(),
            ];
            assert_eq!(out.all, expected);
            assert_eq!(out.weak, expected);
            assert_eq!(out.tlv, expected);
        }
    }

    #[test]
    fn rejects_multi_node_ancestor_cycle() {
        assert!(decode_export_trie(&[0, 1, b'a', 0, 5, 0, 1, b'b', 0, 0]).is_err());
    }

    #[test]
    fn acyclic_path_expansion_remains_bounded() {
        let levels = 24;
        let mut blob = vec![0; levels * 16 + 4];
        for depth in 0..levels {
            let child = (depth + 1) * 16;
            let offset = if child < 128 {
                vec![child as u8]
            } else {
                vec![(child as u8 & 127) | 128, (child >> 7) as u8]
            };
            let mut node = vec![0, 2, b'a', 0];
            node.extend_from_slice(&offset);
            node.extend_from_slice(&[b'b', 0]);
            node.extend_from_slice(&offset);
            blob[depth * 16..depth * 16 + node.len()].copy_from_slice(&node);
        }
        blob[levels * 16..].copy_from_slice(&[2, 0, 0, 0]);
        let error = decode_export_trie(&blob).unwrap_err().to_string();
        assert!(error.contains("too many"), "{error}");
    }
}

//! Discovered PE section fixtures for crate-level tests and benchmarks.
use bald_pe_section_plan::Discovered;
use bald_pe_write_plan::{OutSec, Placement};
use bald_pe_write_types::OutputSectionId;
use rustc_hash::FxHashMap;

/// AMD64 COFF object with 32 section headers; the first is a `.drectve`
/// holding `directives`.
pub fn object_bytes(directives: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 20 + 40 * 32];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&32u16.to_le_bytes());
    bytes[20..28].copy_from_slice(b".drectve");
    bytes[36..40].copy_from_slice(&(directives.len() as u32).to_le_bytes());
    let offset = bytes.len() as u32;
    bytes[40..44].copy_from_slice(&offset.to_le_bytes());
    bytes[56..60].copy_from_slice(&0x100a00u32.to_le_bytes());
    bytes.extend_from_slice(directives);
    bytes
}

/// Ten 64-byte output sections `a` to `h`, `target` and `unmoved`, and `count`
/// placements in rows of 32 (every seventh dropped) spread over the first
/// `sources + 2` sections, or all in `unmoved` when `sources` is 0.
pub fn fixture(count: usize, sources: usize) -> Discovered<'static> {
    let mut outsecs = Vec::new();
    let mut out_index: FxHashMap<&'static [u8], OutputSectionId> = Default::default();
    for name in [b"a".as_slice(), b"b", b"c", b"d", b"e", b"f", b"g", b"h", b"target", b"unmoved"] {
        let id = OutputSectionId::from_usize_unchecked(outsecs.len());
        outsecs.push(OutSec {
            name: name.to_vec(),
            chars: 0x40000040,
            align: 16,
            size: 64,
            rva: 0,
            file_off: 0,
            has_raw: true,
            initialized_size: None,
        });
        out_index.insert(name, id);
    }
    let placements = (0..count.div_ceil(32))
        .map(|row| {
            (0..32.min(count - row * 32))
                .map(|i| Placement {
                    out: OutputSectionId::from_usize_unchecked(if sources == 0 {
                        9
                    } else {
                        (row * 32 + i) % (sources + 2)
                    }),
                    off: (i % 4) as u64,
                    dropped: i % 7 == 0,
                    ..Default::default()
                })
                .collect()
        })
        .collect();
    Discovered { outsecs, out_index, placements, contributions: Vec::new() }
}

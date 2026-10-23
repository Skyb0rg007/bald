//! Time edge construction, including edge allocation; input setup and destruction
//! are outside the timer. Every call starts with empty edge vectors.
use bald_macho_ids::{AtomId, InputSectionId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{ARM64_RELOC_SUBTRACTOR, CPU_TYPE_ARM64, RelocationInfo};
use bald_macho_unwind_graph::add_lsda_edges;
use bald_ragged_table::RaggedTable;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn section(name: &str, index: usize) -> MachoSection {
    MachoSection {
        segname: "__TEXT".into(),
        sectname: name.into(),
        addr: 0,
        size: 0,
        offset: 0,
        align_pow2: 2,
        alignment_offset: 0,
        flags: 0,
        input_section: InputSectionId::from_usize_unchecked(index),
        relocs: Vec::new(),
        rewritten: None,
    }
}

fn fixture(count: usize, case: &str) -> MachoObject<'static> {
    let mut object = MachoObject::empty(CPU_TYPE_ARM64);
    object.sections.clear();
    object.sections.push(section("__eh_frame", 0));
    for index in 1..=count {
        object.sections.push(section("__text", index));
    }
    object.sections.push(section("__gcc_except_tab", count + 1));
    let mut bytes = [12u32.to_le_bytes().as_slice(), &[0; 12]].concat();
    let mut relocs = Vec::new();
    for i in 0..count {
        let start = bytes.len();
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&((start + 4) as u32).to_le_bytes());
        bytes.extend_from_slice(&[0; 24]);
        if case == "no-relocations" {
            continue;
        }
        let references = match case {
            "no-lsda" => 1,
            "many-refs" => 16,
            _ => 2,
        };
        for r in 0..references {
            let address = start + if r == 0 { 8 } else { 16 };
            let target = if r == 0 { i + 2 } else { count + 2 };
            for kind in [ARM64_RELOC_SUBTRACTOR, 0] {
                relocs.push(RelocationInfo {
                    r_address: address as i32,
                    r_info: target as u32 | (3 << 25) | (u32::from(kind) << 28),
                });
            }
        }
    }
    if case == "reversed" {
        relocs.reverse();
    }
    let frame = &mut object.sections[0];
    frame.size = bytes.len() as u64;
    frame.rewritten = Some(bytes);
    frame.relocs = relocs;
    object
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("large");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(50);
    let count = match case {
        "single" => 1,
        "small" => 16,
        "many-refs" => 4096,
        _ => 16_384,
    };
    let objects = [fixture(count, case)];
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    pool.install(|| {
        let mut elapsed = Duration::ZERO;
        let mut fingerprint = 0u64;
        let mut total = 0;
        for _ in 0..iterations {
            let mut edges: RaggedTable<Vec<AtomId>> =
                RaggedTable::from_fn([objects[0].sections.len()], |_, _| Vec::new());
            let start = Instant::now();
            add_lsda_edges(black_box(&objects), black_box(&mut edges));
            elapsed += start.elapsed();
            fingerprint = 0;
            total = 0;
            for (i, row) in edges[0].iter().enumerate() {
                fingerprint = fingerprint
                    .wrapping_mul(0x100000001b3)
                    .wrapping_add(i as u64);
                for edge in row {
                    total += 1;
                    fingerprint = fingerprint
                        .wrapping_mul(0x100000001b3)
                        .wrapping_add(edge.object().index() as u64)
                        .wrapping_mul(0x100000001b3)
                        .wrapping_add(edge.section().index() as u64);
                }
            }
            black_box(edges);
        }
        println!(
            "{{\"ns\":{},\"fdes\":{count},\"edges\":{total},\"fingerprint\":{fingerprint}}}",
            elapsed.as_nanos()
        );
    });
}

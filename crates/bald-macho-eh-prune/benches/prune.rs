//! Complete pruning call; fixture construction and output destruction are untimed.
use bald_macho_eh_prune::prune_eh_frame;
use bald_macho_ids::InputSectionId;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{CPU_TYPE_X86_64, RelocationInfo, X86_64_RELOC_SUBTRACTOR};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn fixture(count: usize, shape: &str) -> (Vec<u8>, Vec<RelocationInfo>) {
    let mut bytes = Vec::new();
    let mut relocs = Vec::new();
    let mut cie = 0;
    for i in 0..count {
        if i.is_multiple_of(256) {
            cie = bytes.len();
            bytes.extend_from_slice(&12u32.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&[0; 8]);
        }
        let start = bytes.len();
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&((start + 4 - cie) as u32).to_le_bytes());
        bytes.extend_from_slice(&(-(start as i64 + 8)).to_le_bytes());
        bytes.extend_from_slice(&[0; 16]);
        for kind in [X86_64_RELOC_SUBTRACTOR, 0] {
            relocs.push(RelocationInfo {
                r_address: (start + 8) as i32,
                r_info: (if kind == 0 { i as u32 + 2 } else { 1 })
                    | (3 << 25)
                    | (u32::from(kind) << 28),
            });
        }
    }
    bytes.extend_from_slice(&[0; 4]);
    if shape == "reverse" {
        // Reverse pairs without changing the order within a pair.
        let len = relocs.len();
        for i in 0..len / 4 {
            relocs.swap(i * 2, len - i * 2 - 2);
            relocs.swap(i * 2 + 1, len - i * 2 - 1);
        }
    }
    (bytes, relocs)
}

fn object(bytes: Vec<u8>, relocs: Vec<RelocationInfo>) -> MachoObject<'static> {
    let mut obj = MachoObject::empty(CPU_TYPE_X86_64);
    obj.sections.clear();
    obj.sections.push(MachoSection {
        segname: "__TEXT".into(),
        sectname: "__eh_frame".into(),
        addr: 0,
        size: bytes.len() as u64,
        offset: 0,
        align_pow2: 3,
        alignment_offset: 0,
        flags: 0,
        input_section: InputSectionId::from_u32(0),
        relocs,
        rewritten: Some(bytes),
    });
    obj
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let shape = args.get(1).map(String::as_str).unwrap_or("mixed");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(50);
    let count = match shape {
        "single" => 1,
        "small" => 16,
        _ => 16_384,
    };
    let (bytes, relocs) = fixture(count, shape);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    pool.install(|| {
        let mut elapsed = Duration::ZERO;
        let mut fingerprint = 0u64;
        let mut output_len = 0;
        for _ in 0..iterations {
            let mut objects = [object(bytes.clone(), relocs.clone())];
            let start = Instant::now();
            prune_eh_frame(black_box(&mut objects), |atom| match shape {
                "live" => true,
                "dead" | "single" => false,
                "sparse" => atom.section().index().is_multiple_of(16),
                "mostly-live" => !atom.section().index().is_multiple_of(256),
                _ => !atom.section().index().is_multiple_of(2),
            });
            elapsed += start.elapsed();
            // Hash every output byte and relocation outside the timer.
            let section = &objects[0].sections[0];
            output_len = section.size;
            fingerprint = objects[0]
                .section_bytes(section)
                .iter()
                .fold(0u64, |h, &b| {
                    h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
                });
            for r in &section.relocs {
                fingerprint = fingerprint
                    .wrapping_mul(0x100000001b3)
                    .wrapping_add(r.r_address as u64)
                    .wrapping_mul(0x100000001b3)
                    .wrapping_add(u64::from(r.r_info));
            }
            black_box(objects);
        }
        println!(
            "{{\"ns\":{},\"fdes\":{count},\"bytes\":{output_len},\"fingerprint\":{fingerprint}}}",
            elapsed.as_nanos()
        );
    });
}

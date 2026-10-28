use bald_coff::CoffObject;
use bald_pe_section_plan::Discovered;
use bald_pe_write_plan::{OutSec, Placement};
use bald_pe_write_types::{InputSectionRef, OutputSectionId};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn object_bytes(directives: &[u8]) -> Vec<u8> {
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
fn fixture(count: usize, sources: usize) -> Discovered<'static> {
    let mut outsecs = Vec::new();
    let mut out_index: rustc_hash::FxHashMap<&'static [u8], OutputSectionId> = Default::default();
    for name in [
        b"a".as_slice(),
        b"b",
        b"c",
        b"d",
        b"e",
        b"f",
        b"g",
        b"h",
        b"target",
        b"unmoved",
    ] {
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
    Discovered {
        outsecs,
        out_index,
        placements,
        contributions: Vec::new(),
    }
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("8-65536");
    let (place, case) = case
        .strip_prefix("place-")
        .map_or((false, case), |rest| (true, rest));
    let (missing, case) = case
        .strip_prefix("missing-")
        .map_or((false, case), |rest| (true, rest));
    let (sources, count) = case.split_once('-').unwrap();
    let sources: usize = sources.parse().unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let directives = (0..sources)
        .map(|i| {
            format!(
                " /merge:{}=target",
                char::from(if missing { b'A' } else { b'a' } + i as u8)
            )
        })
        .collect::<String>();
    let first = object_bytes(directives.as_bytes());
    let empty = object_bytes(&[]);
    let objects: Vec<_> = (0..count.div_ceil(32).max(1))
        .map(|i| CoffObject::parse("bench", if i == 0 { &first } else { &empty }).unwrap())
        .collect();
    let mut elapsed = Duration::ZERO;
    let mut fingerprint = 0;
    for _ in 0..iterations {
        let mut discovered = fixture(count, sources);
        if place {
            for (object, row) in discovered.placements.iter().enumerate() {
                for (section, p) in row.iter().enumerate().filter(|(_, p)| !p.dropped) {
                    discovered.contributions.push((
                        InputSectionRef::from_indices_unchecked(object, section),
                        p.out,
                        0,
                    ));
                }
            }
        }
        let start = Instant::now();
        let plan = bald_pe_section_placement::place(
            black_box(&objects),
            discovered,
            Vec::new(),
            Default::default(),
            false,
            bald_pe_section_plan::DefaultMerges::None,
            None,
        )
        .unwrap();
        elapsed += start.elapsed();
        fingerprint = plan.placements.iter().flatten().fold(0u64, |h, p| {
            h.wrapping_mul(31)
                .wrapping_add(p.out.index() as u64)
                .wrapping_mul(31)
                .wrapping_add(p.off)
        });
        black_box(plan);
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos()
    );
}

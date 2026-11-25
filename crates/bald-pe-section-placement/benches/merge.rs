use bald_coff::CoffObject;
use bald_pe_write_types::InputSectionRef;
use bald_test_support_pe_sections::{fixture, object_bytes};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("8-65536");
    let (place, case) = case.strip_prefix("place-").map_or((false, case), |rest| (true, rest));
    let (missing, case) = case.strip_prefix("missing-").map_or((false, case), |rest| (true, rest));
    let (sources, count) = case.split_once('-').unwrap();
    let sources: usize = sources.parse().unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let directives = (0..sources)
        .map(|i| format!(" /merge:{}=target", char::from(if missing { b'A' } else { b'a' } + i as u8)))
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
                    discovered.contributions.push((InputSectionRef::from_indices_unchecked(object, section), p.out, 0));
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
            h.wrapping_mul(31).wrapping_add(p.out.index() as u64).wrapping_mul(31).wrapping_add(p.off)
        });
        black_box(plan);
    }
    println!("{{\"ns\":{},\"fingerprint\":{fingerprint}}}", elapsed.as_nanos());
}

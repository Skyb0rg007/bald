//! Full constructor; fixture construction and naive query validation are untimed.
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_veneer_ranges::AllocatedRanges;
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("256-shuffled");
    let (count, shape) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let geometry: Vec<[u64; 3]> = if shape == "native" {
        let bytes = std::fs::read(format!(
            "target/component-veneer-ranges-2026-10-24/native-{count}.bin"
        ))
        .unwrap();
        let (rows, tail) = bytes.as_chunks::<24>();
        assert!(tail.is_empty());
        rows.iter()
            .map(|row| {
                std::array::from_fn(|i| {
                    u64::from_le_bytes(row[i * 8..i * 8 + 8].try_into().unwrap())
                })
            })
            .collect()
    } else {
        (0..count)
            .map(|i| {
                let at = match shape {
                    "reverse" => count - i - 1,
                    "shuffled" | "mixed" => (i * 353) % count,
                    "ties" => i % 8,
                    _ => i,
                } as u64;
                let (flags, start, size) = match shape {
                    "nested" => (SHF_ALLOC, at, (count as u64 - at) * 2),
                    "overlap" => (SHF_ALLOC, at * 8, 32),
                    "mixed" if i % 5 == 0 => (0, at * 32, 16),
                    "mixed" if i % 7 == 0 => (SHF_ALLOC, at * 32, 0),
                    _ => (SHF_ALLOC, at * 32, 16),
                };
                [flags, start, size]
            })
            .collect()
    };
    let sections: Vec<_> = geometry
        .iter()
        .map(|&[flags, addr, size]| OutputSection {
            mbind_node: 0,
            name: Box::default(),
            flags,
            addr,
            size,
            sh_type: 1,
            align: 1,
            entsize: 0,
            lma: Lma::at_vma(addr),
            offset: FileOffset::new(0),
            rank: 0,
            inputs: bald_output_section_bits::HostedInputs::NONE,
            script_command: None,
            script_name_primary: true,
            backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
            script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
        })
        .collect();
    let index = AllocatedRanges::new(&sections);
    let mut fingerprint = 0u64;
    for (i, source) in sections
        .iter()
        .enumerate()
        .step_by((sections.len() / 128).max(1))
    {
        for target in [
            source.addr.saturating_sub(1),
            source.addr,
            source.addr.saturating_add(source.size / 2),
            source.addr.saturating_add(source.size),
            u64::MAX,
        ] {
            let contains = |s: &OutputSection| {
                s.flags & SHF_ALLOC != 0
                    && s.addr <= target
                    && target < s.addr.saturating_add(s.size)
            };
            let expected = (contains(source)
                && sections.iter().filter(|s| contains(s)).count() == 1)
                .then(|| target - source.addr);
            let actual =
                index.local_target_offset(OutputSectionId::from_usize_unchecked(i), source, target);
            assert_eq!(actual, expected);
            fingerprint = fingerprint
                .wrapping_mul(31)
                .wrapping_add(actual.unwrap_or(u64::MAX));
        }
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(AllocatedRanges::new(black_box(&sections)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"sections\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        sections.len()
    );
}

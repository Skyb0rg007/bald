//! Complete read-only TLS adjacency validation, including result destruction.
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_segments::validate_tls_adjacent;
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn section(
    name: &[u8],
    flags: u64,
    sh_type: u32,
    size: u64,
    align: u64,
    addr: u64,
) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags,
        sh_type,
        size,
        align,
        addr,
        lma: Lma::at_vma(addr),
        offset: FileOffset::new(0),
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_command: None,
        entsize: 0,
        rank: 0,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("64-none");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1000);
    let mut sections = Vec::new();
    let mut shuffle = false;
    if let Some(("replay", name)) = case.split_once('-') {
        let text = match name {
            "bash" => include_str!("fixtures/bash.tsv"),
            "clang" => include_str!("fixtures/clang.tsv"),
            "libc" => include_str!("fixtures/libc.tsv"),
            "llvm" => include_str!("fixtures/llvm.tsv"),
            _ => panic!("unknown replay"),
        };
        for line in text.lines().filter(|s| !s.starts_with('#')) {
            let f: Vec<_> = line.split_whitespace().collect();
            sections.push(section(
                f[0].as_bytes(),
                f[1].parse().unwrap(),
                f[2].parse().unwrap(),
                f[3].parse().unwrap(),
                f[4].parse().unwrap(),
                f[5].parse().unwrap(),
            ));
        }
    } else {
        let (count, shape) = case.split_once('-').unwrap();
        let count: usize = count.parse().unwrap();
        shuffle = shape == "shuffle";
        for i in 0..count {
            let tls = match shape {
                "none" | "shuffle" => false,
                "one" => i == count / 2,
                "run" | "run-gap" => (count / 2..(count / 2 + 3).min(count)).contains(&i),
                "all" | "gaps" | "excluded" | "zero-live" => true,
                "logical" => i == 0 || i == count - 1,
                "memory" => i == 1 || i == 2,
                _ => panic!("unknown shape"),
            };
            let addr = 0x400000
                + if shape == "zero-live" {
                    0
                } else if shape == "memory" {
                    match i {
                        0 => 128,
                        1 => 0,
                        2 => 256,
                        _ => i as u64 * 512,
                    }
                } else {
                    i as u64
                        * if matches!(shape, "gaps" | "run-gap") {
                            128
                        } else {
                            16
                        }
                };
            let mut s = section(
                format!(".s{i}").as_bytes(),
                SHF_ALLOC | SHF_WRITE | if tls { SHF_TLS } else { 0 },
                if tls && i % 2 == 1 {
                    SHT_NOBITS
                } else {
                    SHT_PROGBITS
                },
                if shape == "zero-live" { 0 } else { 16 },
                16,
                addr,
            );
            if shape == "excluded" {
                if i % 2 == 0 {
                    s.flags &= !SHF_ALLOC;
                } else {
                    s.size = 0;
                    s.inputs = bald_output_section_bits::HostedInputs::NONE;
                }
            }
            sections.push(s);
        }
    }
    let mut order: Vec<_> = (0..sections.len())
        .map(OutputSectionId::from_usize_unchecked)
        .collect();
    if shuffle {
        order.sort_unstable_by_key(|id| (id.index() as u64).wrapping_mul(0x9e3779b97f4a7c15));
    }
    let initial = validate_tls_adjacent(&sections, &order);
    let message = initial
        .as_ref()
        .err()
        .map(|e| format!("{e:#}"))
        .unwrap_or_default();
    if let Some(path) = std::env::var_os("BALD_TLS_CAPTURE") {
        std::fs::write(path, &message).unwrap();
    }
    let fingerprint = message
        .bytes()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for _ in 0..iterations {
        drop(black_box(validate_tls_adjacent(
            black_box(&sections),
            black_box(&order),
        )));
    }
    let ns = start.elapsed().as_nanos();
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"sections\":{},\"error_bytes\":{},\"fingerprint\":{fingerprint}}}",
        sections.len(),
        message.len()
    );
}

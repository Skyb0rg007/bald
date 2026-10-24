use bald_elf_code_fill::code_fill_for;
use bald_elf_types::Arch;
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn fill(output: &mut [u8], runs: &[(usize, u64)], arch: Arch, lld: bool) {
    let mut start = 1;
    for &(length, at) in runs {
        let end = start + length;
        code_fill_for(
            black_box(arch),
            black_box(lld),
            black_box(&mut output[start..end]),
            black_box(at),
        );
        start = end;
    }
}

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("x86-4096");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let (kind, value) = case.split_once('-').unwrap();
    let arch = if kind == "arm" {
        Arch::Aarch64
    } else {
        Arch::X86_64
    };
    let lld = kind == "lld";
    let runs: Vec<(usize, u64)> = if kind == "native" {
        let directory = std::env::var("BALD_NOPS_REPLAY").expect("set replay directory");
        let data = std::fs::read(format!("{directory}/{case}.bin")).unwrap();
        assert_eq!(data.len() % 16, 0);
        data.as_chunks::<16>()
            .0
            .iter()
            .map(|record| {
                (
                    usize::try_from(u64::from_le_bytes(record[..8].try_into().unwrap())).unwrap(),
                    u64::from_le_bytes(record[8..].try_into().unwrap()),
                )
            })
            .collect()
    } else {
        vec![(value.parse().unwrap(), 3)]
    };
    let size: usize = runs.iter().map(|&(length, _)| length).sum();
    let mut output = vec![0xa5; size + 2];
    fill(&mut output, &runs, arch, lld);
    assert_eq!((output[0], output[size + 1]), (0xa5, 0xa5));
    let fingerprint = output
        .iter()
        .fold(0u64, |a, &b| a.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for _ in 0..iterations {
        fill(black_box(&mut output), black_box(&runs), arch, lld);
    }
    black_box(&output);
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"calls\":{},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        runs.len()
    );
}

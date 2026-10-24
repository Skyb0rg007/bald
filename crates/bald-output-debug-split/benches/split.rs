use bald_binary_read::endian::Endian;
use bald_elf_section_table::parse;
use bald_output_debug_split::{add_section, split};
use bald_test_support_elf_rewrite::fixture;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("64le-split-65536");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(10);
    let fields: Vec<_> = case.split('-').collect();
    let is64 = fields[0].starts_with("64");
    let endian = if fields[0].ends_with("le") {
        Endian::Little
    } else {
        Endian::Big
    };
    let count: usize = fields[2].parse().unwrap();
    let input = fixture(is64, endian, is64, count, 4096);
    let run = || {
        if fields[1] == "split" {
            split(black_box(&input), b"image.dbg").unwrap()
        } else {
            (
                add_section(black_box(&input), &[b".debug_info"], b".audit", b"audit").unwrap(),
                vec![],
            )
        }
    };
    let (first, second) = run();
    parse(&first).unwrap();
    if !second.is_empty() {
        parse(&second).unwrap();
    }
    let size = first.len() + second.len();
    let fingerprint = first.iter().chain(&second).fold(0u64, |hash, &byte| {
        hash.wrapping_mul(31).wrapping_add(u64::from(byte))
    });
    drop((first, second));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

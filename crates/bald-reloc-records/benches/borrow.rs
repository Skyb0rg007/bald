use bald_elf_abi::Rela;
use bald_reloc_records::{CompactRela, Relocations};
use std::{hint::black_box, mem::MaybeUninit, time::Instant};

#[inline(never)]
fn consume(row: &Rela) -> u64 {
    let row = black_box(row);
    row.r_offset ^ row.r_info.rotate_left(17) ^ row.r_addend as u64
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("full-many");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(100);
    let (representation, shape) = case.split_once('-').unwrap();
    let count = match shape {
        "empty" => 0,
        "single" => 1,
        "small" => 16,
        "many" | "unaligned" => 65536,
        _ => panic!("unknown shape"),
    };
    let full: Vec<_> = (0..count)
        .map(|i| Rela {
            r_offset: i as u64 * 8,
            r_info: ((i as u64 * 13) << 32) | (i as u64 % 1024),
            r_addend: (i as i64 - 32768) * 19,
        })
        .collect();
    let mut bytes = vec![0u8; 2];
    bytes.extend_from_slice(bytemuck::cast_slice(&full));
    let compact: Vec<_> = full
        .iter()
        .map(|&r| CompactRela::encode(r).unwrap())
        .collect();
    let view = match representation {
        "full" if shape == "unaligned" => Relocations::Full(bytemuck::cast_slice(&bytes[2..])),
        "full" => Relocations::Full(&full),
        "compact" => Relocations::Compact(&compact),
        _ => panic!("unknown representation"),
    };
    let run = || {
        let view = black_box(view);
        let mut scratch = MaybeUninit::uninit();
        let mut hash = 0u64;
        for i in 0..view.len() {
            let row = view.at_with_scratch(i, &mut scratch);
            hash = hash.wrapping_mul(31).wrapping_add(consume(row));
        }
        hash
    };
    let fingerprint = run();
    let expected = full.iter().fold(0u64, |hash, row| {
        hash.wrapping_mul(31).wrapping_add(consume(row))
    });
    assert_eq!(fingerprint, expected);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"records\":{count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

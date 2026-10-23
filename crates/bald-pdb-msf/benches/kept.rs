//! Time retained-range write-back; replacement cloning and fixture setup are untimed.
use bald_pdb_msf::msf::{Kept, Reader};
use bald_pdb_msf_write::write::build_msf_with_block_size;
use std::{collections::BTreeMap, hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("8192-4096-fragmented-patch");
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let block: usize = parts[1].parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let original: Vec<_> = (0..count * block)
        .map(|i| (i * 37 + i / 251) as u8)
        .collect();
    let file = build_msf_with_block_size(std::slice::from_ref(&original), block).unwrap();
    let reader = Reader::new(&file).unwrap();
    let mut ranges = match parts[2] {
        "none" => vec![],
        "single" => std::iter::once(0..original.len()).collect(),
        "fragmented" | "reversed" => (0..count / 8)
            .map(|i| i * 8 * block..(i * 8 + 7) * block)
            .collect(),
        _ => panic!("unknown range shape"),
    };
    if parts[2] == "reversed" {
        ranges.reverse();
    }
    let kept = Kept::from([(0, ranges)]);
    let mut replacement = original.clone();
    for page in (7..count).step_by(8) {
        replacement[page * block] ^= 0xff;
    }
    // A single retained prefix must really be identical.
    if parts[2] == "single" {
        replacement.clone_from(&original);
    }
    if parts[3] == "grow" {
        replacement.extend_from_slice(&vec![0x93; block + 19]);
    }
    let run = |data| {
        reader
            .write_back(BTreeMap::from([(0, data)]), Some(block as u32), true, &kept)
            .unwrap()
    };
    let result = run(replacement.clone());
    assert_eq!(
        result.how,
        if parts[3] == "grow" { "grow" } else { "pages" }
    );
    let fingerprint = result
        .writes
        .iter()
        .fold(result.len as u64, |h, (at, bytes)| {
            bytes.iter().fold(h.wrapping_add(*at as u64), |h, &b| {
                h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
            })
        });
    let mut patched = file.clone();
    patched.resize(result.len, 0);
    for (at, bytes) in result.writes {
        patched[at..at + bytes.len()].copy_from_slice(&bytes);
    }
    assert_eq!(
        Reader::new(&patched).unwrap().stream(0).unwrap().unwrap(),
        replacement
    );
    let mut ns = 0;
    for _ in 0..iterations {
        let data = replacement.clone();
        let start = Instant::now();
        black_box(run(black_box(data)));
        ns += start.elapsed().as_nanos();
    }
    println!(
        "case={case} iterations={iterations} ns={ns} bytes={} ranges={} fingerprint={fingerprint}",
        replacement.len(),
        kept[&0].len()
    );
}

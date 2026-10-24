use bald_macho_rel_support::Strtab;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("16384-short-unique");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(100);
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let unique = if fields[2] == "mixed" {
        count.div_ceil(8)
    } else {
        count
    };
    let prefix = if fields[1] == "long" {
        "_ZN17component_name".repeat(12)
    } else {
        "_symbol_".to_owned()
    };
    let names: Vec<_> = (0..unique)
        .map(|i| format!("{prefix}{i:08x}").into_bytes())
        .collect();
    let mut offsets = Vec::new();
    let mut offset = 1u32;
    let mut warm = Strtab::new();
    for name in &names {
        offsets.push(offset);
        assert_eq!(warm.intern(name).unwrap(), offset);
        offset += name.len() as u32 + 1;
    }
    let expected: u64 = (0..count).map(|i| u64::from(offsets[i % unique])).sum();
    let batch = |table: &mut Strtab| {
        let mut checksum = 0u64;
        for i in 0..count {
            checksum = checksum.wrapping_add(u64::from(
                table.intern(black_box(&names[i % unique])).unwrap(),
            ));
        }
        checksum
    };
    let mut run = || {
        if fields[2] == "hits" {
            batch(&mut warm)
        } else {
            batch(&mut Strtab::new())
        }
    };
    assert_eq!(run(), expected);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"names\":{count},\"unique\":{unique},\"checksum\":{expected}}}",
        start.elapsed().as_nanos()
    );
}

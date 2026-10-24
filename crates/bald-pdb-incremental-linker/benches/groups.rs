//! Time the public linker-stream update; fixture generation and hashing are untimed.
use bald_pdb_incremental_linker::linker_stream;
use bald_pdb_model::CoffGroup;
use std::{hint::black_box, time::Instant};

fn group(i: usize, long: bool) -> CoffGroup {
    CoffGroup {
        section: (1 + i % 3) as u16,
        name: format!(
            "{}.text$group{i:08}",
            if long {
                "section".repeat(36)
            } else {
                String::new()
            }
        )
        .into_bytes(),
        characteristics: ((i % 2) as u32) << 29,
        offset: (i * 32) as u32,
        size: 16,
    }
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let old: usize = fields[0].parse().unwrap();
    let incoming: usize = fields[1].parse().unwrap();
    let shape = fields[2];
    let long = fields.get(3) == Some(&"long");
    let iterations: usize = args[2].parse().unwrap();
    let mut stream = 4u32.to_le_bytes().to_vec();
    for number in 1..=3u16 {
        let mut record = [0; 20];
        record[..2].copy_from_slice(&18u16.to_le_bytes());
        record[2..4].copy_from_slice(&0x1136u16.to_le_bytes());
        record[4..6].copy_from_slice(&number.to_le_bytes());
        stream.extend_from_slice(&record);
    }
    for i in 0..old {
        let key = if shape == "duplicates" {
            i % 128
        } else {
            i * 7919 % old
        };
        bald_pdb_linker::group_record(&mut stream, &group(key, long)).unwrap();
    }
    let size = stream.len();
    stream.extend_from_slice(&[0xa5; 259]);
    let groups: Vec<_> = (0..incoming)
        .map(|i| {
            let key = match shape {
                "hit" if old != 0 => i * 7919 % old,
                "duplicates" => i % 128,
                "newdups" => old + i % 128,
                "mixed" if old != 0 && i % 2 == 0 => i * 7919 % old,
                _ => old + i,
            };
            let mut g = group(key, long);
            g.offset += 8;
            g.size = 24;
            if shape == "newdups" {
                g.offset += (i / 128 * 8) as u32;
            } else if shape == "orphan" {
                g.section = 9;
            } else if shape == "empty" {
                g.name.clear();
                g.characteristics = i as u32;
            }
            g
        })
        .collect();
    let result = linker_stream(&stream, size, None, &[], &groups).unwrap();
    let (bytes, symbols) = result
        .as_ref()
        .map(|(b, s)| (b.as_slice(), *s as usize))
        .unwrap_or((&stream, size));
    let fingerprint = bytes.iter().fold(symbols as u64, |h, &b| {
        h.wrapping_mul(31).wrapping_add(u64::from(b))
    });
    for _ in 0..3 {
        black_box(linker_stream(&stream, size, None, &[], &groups).unwrap());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(linker_stream(black_box(&stream), size, None, &[], black_box(&groups)).unwrap());
    }
    println!(
        "case={case} iterations={iterations} fingerprint={fingerprint} ns={}",
        start.elapsed().as_nanos()
    );
}

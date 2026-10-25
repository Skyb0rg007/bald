//! Complete symbol-shape hashing; object parsing and fixture construction are untimed.
use bald_coff::CoffObject;
use bald_pe_incr_symbol_policy::symbol_shape;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let (shape, count) = args[1].split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let mut data = vec![0; 60 + count * 18];
    data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    data[2..4].copy_from_slice(&1u16.to_le_bytes());
    data[8..12].copy_from_slice(&60u32.to_le_bytes());
    data[12..16].copy_from_slice(&(count as u32).to_le_bytes());
    data[20..25].copy_from_slice(b".text");
    let mut strings = vec![0; 4];
    for i in 0..count {
        let name = match shape {
            "long" => format!("{}symbol_{i:08x}", "namespace::".repeat(24)).into_bytes(),
            "unicode" => format!("目录::对象_{i:08x}").into_bytes(),
            "filtered" => format!(".s{i:06x}").into_bytes(),
            "empty" => Vec::new(),
            _ => format!("s{i:07x}").into_bytes(),
        };
        let record = &mut data[60 + i * 18..60 + (i + 1) * 18];
        if !name.is_empty() && name.len() <= 8 {
            record[..name.len()].copy_from_slice(&name);
        } else {
            record[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
            strings.extend_from_slice(&name);
            strings.push(0);
        }
        record[8..12].copy_from_slice(&(i as u32).to_le_bytes());
        record[12..14].copy_from_slice(&1i16.to_le_bytes());
        record[14..16].copy_from_slice(&0x20u16.to_le_bytes());
        record[16] = if shape == "locals" { 3 } else { 2 };
    }
    let len = strings.len() as u32;
    strings[..4].copy_from_slice(&len.to_le_bytes());
    data.extend_from_slice(&strings);
    let object = CoffObject::parse("fixture.obj", &data).unwrap();
    let fingerprint = u128::from_le_bytes(symbol_shape(&object));
    for _ in 0..3 {
        black_box(symbol_shape(black_box(&object)));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(symbol_shape(black_box(&object)));
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":\"{fingerprint:032x}\"}}",
        start.elapsed().as_nanos()
    );
}

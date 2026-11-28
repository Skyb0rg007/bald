use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_pe_incr_symbol_policy::symbol_shape;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let (shape, count) = args[1].split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let mut data = vec![0; 60 + count * 18];
    Le::put_at::<u16>(&mut data, 0, 0x8664u16);
    Le::put_at(&mut data, 2, 1u16);
    Le::put_at(&mut data, 8, 60u32);
    Le::put_at(&mut data, 12, count as u32);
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
            Le::put_at(record, 4, strings.len() as u32);
            strings.extend_from_slice(&name);
            strings.push(0);
        }
        Le::put_at(record, 8, i as u32);
        Le::put_at(record, 12, 1i16);
        Le::put_at::<u16>(record, 14, 0x20u16);
        record[16] = if shape == "locals" { 3 } else { 2 };
    }
    let len = strings.len() as u32;
    Le::put_at::<u32>(&mut strings, 0, len);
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
    println!("{{\"ns\":{},\"fingerprint\":\"{fingerprint:032x}\"}}", start.elapsed().as_nanos());
}

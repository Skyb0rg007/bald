//! Complete DLL-to-import-library conversion; fixture setup/checks are untimed.
use bald_pe_dll_import::import_library;
use std::{hint::black_box, time::Instant};

fn put(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn dll(count: usize, length: usize, machine: u16, shape: &str) -> Vec<u8> {
    let mut image = vec![0; 0x200];
    image[..2].copy_from_slice(b"MZ");
    put(&mut image, 0x3c, 0x40);
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    image[0x44..0x46].copy_from_slice(&machine.to_le_bytes());
    image[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
    image[0x54..0x56].copy_from_slice(&240u16.to_le_bytes());
    image[0x56..0x58].copy_from_slice(&0x2022u16.to_le_bytes());
    let (magic, directories) = if machine == 0x14c {
        (0x10bu16, 92)
    } else {
        (0x20bu16, 108)
    };
    image[0x58..0x5a].copy_from_slice(&magic.to_le_bytes());
    put(&mut image, 0x58 + 60, 0x200);
    put(&mut image, 0x58 + directories, 16);
    put(&mut image, 0x58 + directories + 4, 0x3000);
    put(&mut image, 0x58 + directories + 8, 40);
    let section = 0x58 + 240;
    image[section..section + 6].copy_from_slice(b".edata");
    put(&mut image, section + 12, 0x3000);
    put(&mut image, section + 20, 0x200);
    put(&mut image, section + 36, 0x4000_0040);
    let mut data = vec![0; 40 + count * 10];
    put(&mut data, 20, count as u32);
    put(&mut data, 24, count as u32);
    put(&mut data, 28, 0x3000 + 40);
    put(&mut data, 32, 0x3000 + 40 + count as u32 * 4);
    put(&mut data, 36, 0x3000 + 40 + count as u32 * 8);
    for i in 0..count {
        // All names alias a code address outside the export metadata section.
        put(&mut data, 40 + i * 4, 0x1000);
        let at = 0x3000 + data.len() as u32;
        put(&mut data, 40 + count * 4 + i * 4, at);
        let ordinal = 40 + count * 8 + i * 2;
        data[ordinal..ordinal + 2].copy_from_slice(&(i as u16).to_le_bytes());
        let name = format!("function_{i:08x}");
        if shape == "utf8" {
            data.extend("λ".as_bytes().iter().copied().cycle().take(length / 2 * 2));
        } else {
            data.extend(name.bytes().cycle().take(length));
        }
        data.push(0);
    }
    let at = 0x3000 + data.len() as u32;
    put(&mut data, 12, at);
    data.extend_from_slice(b"example.dll\0");
    put(&mut image, section + 8, data.len() as u32);
    put(&mut image, section + 16, data.len() as u32);
    image.extend_from_slice(&data);
    image
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args.get(1).map(|s| s.parse().unwrap()).unwrap_or(8192);
    let length: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(256);
    let machine: u16 = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(0x8664);
    let shape = args.get(4).map(String::as_str).unwrap_or("ascii");
    let iterations: usize = args.get(5).map(|s| s.parse().unwrap()).unwrap_or(10);
    let image = dll(count, length, machine, shape);
    let run = || import_library(black_box(&image)).unwrap().unwrap();
    let output = run();
    let mut wire = output.archive;
    for name in std::iter::once(output.name).chain(output.exports) {
        wire.extend_from_slice(name.as_bytes());
        wire.push(0);
    }
    if let Some(path) = args.get(6) {
        std::fs::write(path, &wire).unwrap();
    }
    let fingerprint = wire.iter().fold(0u64, |h, &b| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(b))
    });
    drop(wire);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

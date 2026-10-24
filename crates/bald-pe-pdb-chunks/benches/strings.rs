//! Read linker-made export chunks; image construction and fingerprinting untimed.
use bald_pe_pdb_chunks::{Bytes, Image};
use std::{borrow::Cow, hint::black_box, time::Instant};

struct Owned<'a>(&'a [u8]);
impl Bytes for Owned<'_> {
    fn bytes(&self, at: usize, len: usize) -> Option<Cow<'_, [u8]>> {
        self.0
            .get(at..at.checked_add(len)?)
            .map(|b| Cow::Owned(b.to_vec()))
    }
}
fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn fixture(count: usize, length: usize, shape: &str) -> Vec<u8> {
    let names = 64 + count * 4;
    let stride = length + 1;
    let mut bytes = vec![0; 512 + names + count * stride + 64];
    put(&mut bytes, 0x3c, 64);
    bytes[64..68].copy_from_slice(b"PE\0\0");
    bytes[70..72].copy_from_slice(&1u16.to_le_bytes());
    bytes[84..86].copy_from_slice(&240u16.to_le_bytes());
    bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
    put(&mut bytes, 88 + 108, 16);
    put(&mut bytes, 88 + 112, 0x1000);
    put(&mut bytes, 88 + 116, 40);
    let raw_size = bytes.len() - 512;
    put(&mut bytes, 328 + 8, raw_size as u32);
    put(&mut bytes, 328 + 12, 0x1000);
    put(&mut bytes, 328 + 16, raw_size as u32);
    put(&mut bytes, 328 + 20, 512);
    put(&mut bytes, 512 + 24, count as u32);
    put(&mut bytes, 512 + 32, 0x1040);
    for i in 0..count {
        put(
            &mut bytes,
            512 + 64 + i * 4,
            (0x1000 + names + i * stride) as u32,
        );
        let start = 512 + names + i * stride;
        bytes[start..start + length].fill(b'a' + (i % 26) as u8);
    }
    if shape == "tail" {
        bytes.truncate(512 + names + count * stride);
    }
    if shape == "missing" && count != 0 {
        let start = 512 + names + (count - 1) * stride;
        bytes[start..].fill(b'x');
    }
    bytes
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let length: usize = fields[1].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let bytes = fixture(count, length, fields[2]);
    let borrowed = bytes.as_slice();
    let owned = Owned(&bytes);
    let source: &dyn Bytes = if fields[3] == "owned" {
        &owned
    } else {
        &borrowed
    };
    let image = Image::parse(source).unwrap();
    let chunks = image.table_chunks(0);
    let fingerprint = chunks.iter().fold(0u64, |h, c| {
        h.wrapping_mul(31).wrapping_add(c.rva).wrapping_add(c.size)
    });
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(black_box(&image).table_chunks(black_box(0)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

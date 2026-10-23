//! Time the public raw-profile reader, including name hashing and interning.
use bald_temporal_profile::read;
use std::{hint::black_box, time::Instant};

fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn leb(bytes: &mut Vec<u8>, mut value: usize) {
    loop {
        let next = value >> 7;
        bytes.push((value & 127) as u8 | if next == 0 { 0 } else { 128 });
        value = next;
        if value == 0 {
            break;
        }
    }
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mangled");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20);
    let length = match case {
        "short" => 24,
        "mangled" | "compressed" | "repeated" => 96,
        "long" => 256,
        _ => panic!("expected short, mangled, long, compressed or repeated"),
    };
    let mut names = b"foo\x01bar".to_vec();
    for i in 0..20_000 {
        names.push(1);
        let start = names.len();
        names.extend_from_slice(format!("function_{i:08x}_").as_bytes());
        names.resize(start + length, b'a' + (i % 26) as u8);
    }
    let mut blob = Vec::new();
    leb(&mut blob, names.len());
    if matches!(case, "compressed" | "repeated") {
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&names, 6);
        leb(&mut blob, compressed.len());
        blob.extend_from_slice(&compressed);
    } else {
        leb(&mut blob, 0);
        blob.extend_from_slice(&names);
    }
    // LLVM raw v8, 64-bit little endian: header, two records, two timestamps.
    let mut bytes = vec![0; 200];
    put(&mut bytes, 0, 0xff6c70726f667281);
    put(&mut bytes, 8, 8 | 1 << 63);
    put(&mut bytes, 24, 2);
    put(&mut bytes, 40, 2);
    put(&mut bytes, 56, blob.len() as u64);
    put(&mut bytes, 80, 1);
    // NameRef is MD5's low 64 bits. Other functions were not called.
    for (i, hash) in [0x5cf8c24cdb18bdac, 0xe413754a191db537]
        .into_iter()
        .enumerate()
    {
        let at = 88 + i * 48;
        put(&mut bytes, at, hash);
        put(
            &mut bytes,
            at + 16,
            (i as u64 * 8).wrapping_sub(i as u64 * 48),
        );
        bytes[at + 40..at + 44].copy_from_slice(&1u32.to_le_bytes());
    }
    put(&mut bytes, 184, 2);
    put(&mut bytes, 192, 1);
    bytes.extend_from_slice(&blob);
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    let modules = if case == "repeated" { 8 } else { 1 };
    let module = bytes.clone();
    for _ in 1..modules {
        bytes.extend_from_slice(&module);
    }
    let expected = vec![
        (0..modules)
            .map(|_| b"bar".to_vec())
            .chain((0..modules).map(|_| b"foo".to_vec()))
            .collect::<Vec<_>>(),
    ];
    assert_eq!(read(&bytes).unwrap(), expected);
    black_box(read(&bytes).unwrap());
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(read(black_box(&bytes)).unwrap());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"names\":20002,\"name_length\":{length},\"modules\":{modules},\"trace\":{expected:?}}}",
        start.elapsed().as_nanos()
    );
}

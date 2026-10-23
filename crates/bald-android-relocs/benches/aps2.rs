//! APS2 encoding and in-place packing; fixture construction is untimed.
use bald_android_relocs::{bound, encode, pack_into};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("rela64");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20);
    let (wide, rela, packing) = match case {
        "rel32" => (false, false, false),
        "rela32" => (false, true, false),
        "rel64" => (true, false, false),
        "rela64" => (true, true, false),
        "pack32" => (false, true, true),
        "pack64" => (true, true, true),
        _ => panic!("unknown case"),
    };
    let n = 65_536;
    let width = if wide { 8 } else { 4 };
    let mut raw = vec![0x55]; // Exercise unaligned input too.
    for i in 0..n {
        let address = 0x10000 + i as u64 * 8;
        let info = if wide {
            ((i % 257) as u64) << 32 | 8
        } else {
            ((i % 257) as u64) << 8 | 8
        };
        let addend = if i % 7 == 0 {
            -(i as i64)
        } else {
            i as i64 * 16
        };
        for value in [address, info]
            .into_iter()
            .chain(rela.then_some(addend as u64))
        {
            raw.extend_from_slice(&value.to_le_bytes()[..width]);
        }
    }
    let raw = &raw[1..];
    let frame = encode(raw, wide, rela).unwrap();
    let fingerprint = frame.iter().fold(0u64, |h, &byte| {
        h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(byte))
    });
    let reservation = bound(n as u64);
    let mut image = vec![0xa5; 37 + reservation as usize + 19];
    image[37..37 + raw.len()].copy_from_slice(raw);
    let size = pack_into(&mut image, 37, reservation, n as u64, wide, rela).unwrap();
    assert_eq!(size as usize, frame.len());
    assert_eq!(&image[37..37 + frame.len()], frame);
    assert!(
        image[37 + frame.len()..37 + reservation as usize]
            .iter()
            .all(|&byte| byte == 0)
    );
    assert!(
        image[..37]
            .iter()
            .chain(&image[37 + reservation as usize..])
            .all(|&byte| byte == 0xa5)
    );
    black_box(encode(raw, wide, rela).unwrap());
    let start = Instant::now();
    for _ in 0..iterations {
        if packing {
            // Restoring the raw records is part of this timed case.
            image[37..37 + raw.len()].copy_from_slice(raw);
            black_box(
                pack_into(black_box(&mut image), 37, reservation, n as u64, wide, rela).unwrap(),
            );
        } else {
            black_box(encode(black_box(raw), wide, rela).unwrap());
        }
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"records\":{n},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        frame.len()
    );
}

//! Public relocatable compression pass; image construction/fingerprinting untimed.
use bald_input_cache_state::CacheHandles;
use bald_output_rel_compress::cached;
use std::{hint::black_box, time::Instant};

fn put(bytes: &mut [u8], at: usize, width: usize, value: u64, big: bool) {
    for i in 0..width {
        bytes[at + if big { width - 1 - i } else { i }] = (value >> (8 * i)) as u8;
    }
}
fn fixture(count: usize, wide: bool, big: bool, shape: &str) -> Vec<u8> {
    let (ehdr, entsize, word, shoff_at, entsize_at, fields) = if wide {
        (64usize, 64usize, 8, 40, 58, [0, 4, 8, 24, 32, 40, 48])
    } else {
        (52, 40, 4, 32, 46, [0, 4, 8, 16, 20, 24, 32])
    };
    let names = b"\0.debug_payload\0";
    let payload = ehdr + names.len();
    let shoff = (payload + count.saturating_sub(2) * 256).next_multiple_of(word);
    let mut bytes = vec![0; shoff + count * entsize];
    bytes[..7].copy_from_slice(&[
        0x7f,
        b'E',
        b'L',
        b'F',
        if wide { 2 } else { 1 },
        if big { 2 } else { 1 },
        1,
    ]);
    put(&mut bytes, 16, 2, 1, big);
    put(
        &mut bytes,
        18,
        2,
        if big {
            if wide { 21 } else { 20 }
        } else if wide {
            62
        } else {
            3
        },
        big,
    );
    put(&mut bytes, 20, 4, 1, big);
    put(&mut bytes, shoff_at, word, shoff as u64, big);
    put(&mut bytes, entsize_at, 2, entsize as u64, big);
    put(
        &mut bytes,
        entsize_at + 2,
        2,
        if count >= 65535 { 0 } else { count as u64 },
        big,
    );
    put(
        &mut bytes,
        entsize_at + 4,
        2,
        if count < 2 {
            0
        } else if count >= 65535 {
            65535
        } else {
            1
        },
        big,
    );
    bytes[ehdr..payload].copy_from_slice(names);
    if count >= 65535 {
        put(&mut bytes, shoff + fields[4], word, count as u64, big);
        put(&mut bytes, shoff + fields[5], 4, 1, big);
    }
    for i in 1..count {
        let at = shoff + i * entsize;
        let (kind, offset, size) = if i == 1 {
            (3, ehdr, names.len())
        } else {
            (
                if shape == "nobits" { 8 } else { 1 },
                payload + (i - 2) * 256,
                if shape == "empty" { 0 } else { 256 },
            )
        };
        put(
            &mut bytes,
            at + fields[0],
            4,
            if i == 1 { 0 } else { 1 },
            big,
        );
        put(&mut bytes, at + fields[1], 4, kind, big);
        put(
            &mut bytes,
            at + fields[2],
            word,
            if shape == "allocated" && i > 1 { 2 } else { 0 },
            big,
        );
        put(&mut bytes, at + fields[3], word, offset as u64, big);
        put(&mut bytes, at + fields[4], word, size as u64, big);
        put(&mut bytes, at + fields[6], word, 1 << (i % 4), big);
        if i > 1 {
            bytes[offset..offset + 256].fill(i as u8);
        }
    }
    bytes
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let format = fields[1];
    let shape = fields[2];
    let iterations: usize = args[2].parse().unwrap();
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build_global()
        .unwrap();
    let image = fixture(
        count,
        format.starts_with("64"),
        format.ends_with("be"),
        shape,
    );
    let scheme = |_: &[u8]| match shape {
        "zlib" => Some(1),
        "zstd" => Some(2),
        _ => None,
    };
    let run = || {
        cached(
            black_box(&image),
            black_box(&scheme),
            (CacheHandles::new(None).commit().read(), false, false),
        )
        .unwrap()
    };
    let result = run();
    let length = result.as_ref().map_or(0, Vec::len);
    let fingerprint = result.as_ref().map_or(0, |bytes| {
        bytes
            .iter()
            .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
    });
    drop(result);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint},\"length\":{length}}}",
        start.elapsed().as_nanos()
    );
}

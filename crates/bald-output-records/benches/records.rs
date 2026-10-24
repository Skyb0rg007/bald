//! Time complete public serialization; independent decoding checks are untimed.
use bald_output_records::{Piece, ihex, srec};
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("ihex-4096-low");
    let parts: Vec<_> = case.split('-').collect();
    let size: usize = parts[1].parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let input: Vec<_> = (0..size).map(|i| (i * 73 + i / 256) as u8).collect();
    let base = match parts[2] {
        "high" => 0x1234_5670,
        "boundary" => 0xfff8,
        _ => 0x1000,
    };
    let pieces: Vec<_> = if parts[2] == "split" {
        (0..size.div_ceil(17))
            .map(|i| Piece {
                lma: base + i as u64 * 64,
                offset: (i * 17) as u64,
                size: (size - i * 17).min(17) as u64,
            })
            .collect()
    } else {
        vec![Piece {
            lma: base,
            offset: 0,
            size: size as u64,
        }]
    };
    // Empty pieces are not produced by layout and SREC's width selection expects nonempty ones.
    let pieces: Vec<_> = pieces.into_iter().filter(|p| p.size != 0).collect();
    let name = match parts[2] {
        "name0" => "",
        "name40" => "0123456789012345678901234567890123456789",
        "name80" => {
            "01234567890123456789012345678901234567890123456789012345678901234567890123456789"
        }
        _ => "fixture.srec",
    };
    let emit = || {
        if parts[0] == "ihex" {
            ihex(black_box(&input), black_box(&pieces), base).unwrap()
        } else {
            srec(black_box(&input), black_box(&pieces), base, name).unwrap()
        }
    };
    let bytes = emit();
    let mut decoded = Vec::new();
    let mut segment = 0u64;
    let mut linear = 0u64;
    for line in bytes.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
        assert_eq!(line.last(), Some(&b'\r'));
        let text = std::str::from_utf8(&line[..line.len() - 1]).unwrap();
        let first = if parts[0] == "ihex" { 1 } else { 2 };
        let raw: Vec<_> = (first..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect();
        let checksum = raw.iter().fold(0u8, |sum, b| sum.wrapping_add(*b));
        if parts[0] == "ihex" {
            assert_eq!(text.as_bytes()[0], b':');
            assert_eq!(checksum, 0);
            assert_eq!(raw.len(), raw[0] as usize + 5);
            let data = &raw[4..raw.len() - 1];
            match raw[3] {
                0 => {
                    let addr = segment + linear + u64::from(u16::from_be_bytes([raw[1], raw[2]]));
                    decoded.extend(data.iter().enumerate().map(|(i, &b)| (addr + i as u64, b)));
                }
                2 => segment = u64::from(u16::from_be_bytes(data.try_into().unwrap())) << 4,
                4 => linear = u64::from(u16::from_be_bytes(data.try_into().unwrap())) << 16,
                1 | 3 | 5 => {}
                _ => panic!("unexpected record"),
            }
        } else {
            assert_eq!(text.as_bytes()[0], b'S');
            assert_eq!(checksum, 255);
            assert_eq!(raw.len(), raw[0] as usize + 1);
            let kind = text.as_bytes()[1] - b'0';
            if (1..=3).contains(&kind) {
                let width = usize::from(kind) + 1;
                let addr = raw[1..1 + width]
                    .iter()
                    .fold(0u64, |a, b| (a << 8) | u64::from(*b));
                decoded.extend(
                    raw[1 + width..raw.len() - 1]
                        .iter()
                        .enumerate()
                        .map(|(i, &b)| (addr + i as u64, b)),
                );
            }
        }
    }
    let expected: Vec<_> = pieces
        .iter()
        .flat_map(|p| {
            input[p.offset as usize..(p.offset + p.size) as usize]
                .iter()
                .enumerate()
                .map(move |(i, &b)| (p.lma + i as u64, b))
        })
        .collect();
    assert_eq!(decoded, expected);
    let fingerprint = bytes
        .iter()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(*b)));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(emit());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"input_bytes\":{size},\"output_bytes\":{},\"output_capacity\":{},\"pieces\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        bytes.len(),
        bytes.capacity(),
        pieces.len()
    );
}

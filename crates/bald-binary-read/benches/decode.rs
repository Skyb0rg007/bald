use bald_binary_read::Cursor;
use std::{hint::black_box, time::Instant};

const COUNT: usize = 8192;

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("unsigned-mixed");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(100);
    let (kind, shape) = case.split_once('-').unwrap();
    let signed = match kind {
        "unsigned" => false,
        "signed" => true,
        _ => panic!("unknown decoder"),
    };
    let mut state = 0x123456789abcdef0u64;
    let mut bytes = Vec::new();
    let mut expected = 0u64;
    for _ in 0..COUNT {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let width = match shape {
            "mixed" => [1, 1, 1, 1, 2, 2, 3, 5, 10][state as usize % 9],
            "padded" => 10,
            _ => shape.parse::<usize>().unwrap(),
        };
        let bits = (width * 7).min(64);
        let mask = u64::MAX >> (64 - bits);
        let value = if shape == "padded" {
            state & 63
        } else {
            state & mask
        };
        let value = if signed && bits < 64 {
            ((value << (64 - bits)) as i64 >> (64 - bits)) as u64
        } else {
            value
        };
        expected = expected.wrapping_add(value);
        let mut value = value;
        for i in 0..width {
            bytes.push((value as u8 & 127) | if i + 1 == width { 0 } else { 128 });
            value = if signed {
                ((value as i64) >> 7) as u64
            } else {
                value >> 7
            };
        }
    }
    let run: fn(&[u8]) -> (u64, usize) = if signed { read_signed } else { read_unsigned };
    assert_eq!(run(&bytes), (expected, bytes.len()));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run(black_box(&bytes)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"values\":{COUNT},\"size\":{},\"checksum\":{expected}}}",
        start.elapsed().as_nanos(),
        bytes.len()
    );
}

#[inline(never)]
fn read_unsigned(input: &[u8]) -> (u64, usize) {
    let mut cursor = Cursor::new(input);
    let mut checksum = 0u64;
    for _ in 0..COUNT {
        checksum = checksum.wrapping_add(cursor.read_uleb128().unwrap());
    }
    (checksum, cursor.position())
}

#[inline(never)]
fn read_signed(input: &[u8]) -> (u64, usize) {
    let mut cursor = Cursor::new(input);
    let mut checksum = 0u64;
    for _ in 0..COUNT {
        checksum = checksum.wrapping_add(cursor.read_sleb128().unwrap() as u64);
    }
    (checksum, cursor.position())
}

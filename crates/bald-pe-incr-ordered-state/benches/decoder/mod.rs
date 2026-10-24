//! Decode whole counted row blobs; fixtures and full result checks are untimed.
use bald_cache_codec::write_usize;
use bald_pe_incr_ordered_state::{Row, decode_rows, encode_row};
use std::{hint::black_box, time::Instant};
fn fixture(count: usize, width: usize, shape: &str) -> (Vec<u8>, Vec<Row>, usize) {
    let group = usize::from(shape == "callbacks");
    let rows: Vec<_> = (0..count)
        .map(|i| Row {
            owner: (i % 17) as u32,
            ordinal: i as u32,
            output: 3,
            alignment: 1 << (i % 5),
            offset: (1u64 << 40) + i as u64 * 16,
            len: if i % 7 == 0 { 0 } else { 8 },
            key: if shape == "wide" {
                vec![0xfe; 256]
            } else {
                format!("key-{i:08}\0").into_bytes()
            },
            name: if group == 0 {
                b".tls$M".to_vec()
            } else {
                b".CRT$XLM".to_vec()
            },
            definitions: (0..width)
                .map(|j| ((1u128 << 100) + j as u128 * 17, j as u32))
                .collect(),
        })
        .collect();
    let mut bytes = Vec::new();
    write_usize(&mut bytes, count);
    for row in &rows {
        encode_row(row, &mut bytes);
    }
    if shape == "badcount" {
        bytes[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    } else if shape == "truncated" {
        bytes.pop();
    }
    (bytes, rows, group)
}
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let width: usize = parts[1].parse().unwrap();
    let n: usize = args[2].parse().unwrap();
    let (bytes, rows, group) = fixture(count, width, parts[2]);
    let valid = !matches!(parts[2], "badcount" | "truncated");
    let expected = valid.then_some(rows);
    assert_eq!(decode_rows(&bytes, group), expected);
    let fingerprint = twox_hash::XxHash3_128::oneshot(&bytes);
    let length = bytes.len();
    let begin = Instant::now();
    for _ in 0..n {
        black_box(decode_rows(black_box(&bytes), black_box(group)));
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(decode_rows(&bytes, group), expected);
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{n},\"ns\":{ns},\"fingerprint\":{fingerprint},\"length\":{length}}}"
    );
}

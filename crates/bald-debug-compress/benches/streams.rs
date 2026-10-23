use bald_debug_compress::{zlib, zstd};
use std::{hint::black_box, io::Read, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("zlib6-65536-words");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(100);
    let mut fields = case.split('-');
    let codec = fields.next().unwrap();
    let length: usize = fields.next().unwrap().parse().unwrap();
    let pattern = fields.next().unwrap();
    let data = if pattern == "random" {
        let mut state = 0x123456789abcdef0u64;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    } else {
        let mut data = Vec::with_capacity(length + 64);
        let mut index = 0;
        while data.len() < length {
            data.extend_from_slice(format!("debug_info entry {} ", index % 977).as_bytes());
            index += 1;
        }
        data.truncate(length);
        data
    };
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build_global()
        .unwrap();
    let level = codec
        .strip_prefix("zlib")
        .map(|value| value.parse::<u8>().unwrap());
    if level.is_none() {
        assert_eq!(codec, "zstd");
    }
    let run = || match level {
        Some(level) => zlib(black_box(&data), level),
        None => zstd(black_box(&data)),
    };
    let encoded = run();
    let size = encoded.len();
    let fingerprint = encoded
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let decoded = if codec.starts_with("zlib") {
        miniz_oxide::inflate::decompress_to_vec_zlib(&encoded).unwrap()
    } else {
        let mut source = encoded.as_slice();
        let mut decoded = Vec::new();
        while !source.is_empty() {
            ruzstd::decoding::StreamingDecoder::new(&mut source)
                .unwrap()
                .read_to_end(&mut decoded)
                .unwrap();
        }
        decoded
    };
    assert_eq!(decoded, data);
    drop((encoded, decoded));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

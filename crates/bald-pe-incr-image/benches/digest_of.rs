use bald_pe_incr_image::image::{Image, chunk_hashes, digest, digest_of};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("random-256");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(1000);
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build_global()
        .unwrap();
    let full = matches!(shape, "fresh" | "cached" | "patched");
    let mut seed = 0x9e3779b97f4a7c15u64;
    let chunks: Vec<_> = (0..if full { 0 } else { count })
        .map(|i| match shape {
            "zero" => 0,
            "ordered" => i as u128,
            "random" => {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let low = seed;
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                u128::from(low) | (u128::from(seed) << 64)
            }
            _ => unreachable!(),
        })
        .collect();
    let len = count.saturating_mul(1 << 20).saturating_sub(17);
    let bytes: Vec<_> = (0..if full { count } else { 0 })
        .map(|i| i.wrapping_mul(71) as u8)
        .collect();
    let base_chunks = chunk_hashes(&bytes);
    let mut image = Image::new(&bytes);
    if shape == "patched" && !bytes.is_empty() {
        image.write(bytes.len() / 2, &[0xa5]).unwrap();
    }
    let run = || match shape {
        "fresh" => digest(black_box(&bytes)),
        "cached" | "patched" => black_box(&image).digest(black_box(&base_chunks)),
        _ => digest_of(black_box(len), black_box(&chunks)),
    };
    let fingerprint = u128::from_le_bytes(run());
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

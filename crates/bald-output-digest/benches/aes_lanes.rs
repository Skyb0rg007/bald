//! Compare the established AES-NI loop with runtime dispatch in one binary.
use bald_output_digest::{DigestPartial, digest_chunk_partial};
use std::{hint::black_box, time::Instant};

#[cfg(target_arch = "x86_64")]
fn legacy(ci: usize, chunk: &[u8]) -> DigestPartial {
    if bald_x86_features::has_aes() {
        // SAFETY: guarded by the runtime AES-NI test, as in the old dispatcher.
        unsafe { bald_output_digest::digest_chunk_aes(ci, chunk) }
    } else {
        bald_output_digest::digest_chunk_scalar(ci, chunk)
    }
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("dispatch");
    let len: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1 << 20);
    let iterations: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(4096);
    let digest: fn(usize, &[u8]) -> DigestPartial = match mode {
        "dispatch" => digest_chunk_partial,
        #[cfg(target_arch = "x86_64")]
        "legacy" => legacy,
        #[cfg(target_arch = "x86_64")]
        "aes" => {
            assert!(bald_x86_features::has_aes());
            // SAFETY: the runtime AES-NI test above guards this function.
            |ci, chunk| unsafe { bald_output_digest::digest_chunk_aes(ci, chunk) }
        }
        _ => panic!("unknown mode {mode}"),
    };
    let data: Vec<u8> = (0..len).map(|i| (i as u8) ^ (i >> 8) as u8).collect();
    let expected = digest(47, &data);
    assert_eq!(expected, digest_chunk_partial(47, &data));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(digest(black_box(47), black_box(&data)));
    }
    println!(
        "{{\"mode\":\"{mode}\",\"len\":{len},\"iterations\":{iterations},\"ns\":{}}}",
        start.elapsed().as_nanos()
    );
}

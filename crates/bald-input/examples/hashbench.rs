//! Microbenchmark for the fused name hash: single-threaded, tight loop,
//! so route-hash latency changes show up loud even on a noisy box.
fn main() {
    let context = bald_input_name::NameHashContext::default();
    let keys = context.keys();
    // Synthetic strtab shaped like mangled C++ names: 200k names, ~250B.
    let mut strtab: Vec<u8> = vec![0];
    let mut offsets = Vec::new();
    let mut x: u64 = 0x1234_5678_9abc_def0;
    for _ in 0..200_000 {
        offsets.push(strtab.len() as u32);
        let len = 40 + (x % 400) as usize;
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            strtab.push((x % 255) as u8 + 1);
        }
        strtab.push(0);
    }
    let mut best = u128::MAX;
    let mut sink = 0u64;
    for _ in 0..15 {
        let t = std::time::Instant::now();
        for &off in &offsets {
            let (_, h, c) = bald_input_name::c_str_hash2(keys, &strtab, off);
            sink = sink.wrapping_add(h ^ c);
        }
        best = best.min(t.elapsed().as_nanos());
    }
    let bytes: usize = strtab.len();
    println!(
        "best {:.3} ms  {:.2} GB/s  (sink {sink:x})",
        best as f64 / 1e6,
        bytes as f64 / best as f64
    );
}

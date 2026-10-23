//! Includes fresh input copying, sorting, encoding and output destruction.
use bald_elf_relr::encode_relr_words;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("8-dense");
    let (word, shape) = case.split_once('-').unwrap();
    let word: u64 = word.parse().unwrap();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let mut input: Vec<u64> = (0..65_536u64)
        .map(|i| {
            0x10000
                + word
                    * match shape {
                        "dense" | "shuffled" => i,
                        "clustered" => i / 40 * 1024 + i % 40,
                        "sparse" => i * 1024,
                        "duplicates" => i / 3,
                        _ => panic!("unknown shape"),
                    }
        })
        .collect();
    if shape == "shuffled" {
        let mut state = 0x12345678u64;
        for i in (1..input.len()).rev() {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            input.swap(i, state as usize % (i + 1));
        }
    }
    let output = encode_relr_words(&mut input.clone(), word);
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &v| h.wrapping_mul(0x100000001b3).wrapping_add(v));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(encode_relr_words(
            &mut black_box(&input).clone(),
            black_box(word),
        ));
    }
    println!(
        "{{\"ns\":{},\"addresses\":{},\"words\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        input.len(),
        output.len()
    );
}

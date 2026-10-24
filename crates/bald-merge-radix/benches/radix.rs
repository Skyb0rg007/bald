//! Complete ordered-index construction; input generation and storage destruction
//! are outside the timer. Both retained map representations are fingerprinted.
use bald_input_storage::LinkStorage;
use bald_merge_radix::{BLOCK_BUCKETS, OrderedRadix, PreparedOffsetMap};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn fingerprint(map: PreparedOffsetMap<'_>) -> (usize, u64) {
    if map.slots().is_empty() {
        return (0, 0);
    }
    let fold = |h: u64, value: u32| h.wrapping_mul(0x100000001b3).wrapping_add(u64::from(value));
    if map.coarse() == 0 {
        let wide: &[u32] = bytemuck::cast_slice(map.slots());
        return (wide.len(), wide.iter().copied().fold(0, fold));
    }
    let fine: &[u16] = bytemuck::cast_slice(map.slots());
    // SAFETY: OrderedRadix::finish retains one u32 base per compact block in
    // the still-live LinkStorage, and exposes that table's address in coarse().
    let coarse = unsafe {
        std::slice::from_raw_parts(
            map.coarse() as *const u32,
            fine.len().div_ceil(BLOCK_BUCKETS),
        )
    };
    let hash = fine.iter().enumerate().fold(0, |h, (i, &value)| {
        fold(h, coarse[i / BLOCK_BUCKETS] + u32::from(value))
    });
    (fine.len(), hash)
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("compact-long");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(50);
    let (format, shape) = case.split_once('-').unwrap();
    let compact = format == "compact";
    let count = match shape {
        "empty" => 0,
        "single" => 1,
        "tiny" | "huge" => 16,
        _ => 65_536,
    };
    let mut next = 0u32;
    let starts: Vec<u32> = (0..count)
        .map(|i: usize| {
            let at = next;
            next += match shape {
                "packed" => 1,
                "short" | "tiny" | "single" => 12,
                "medium" => 64,
                "pair" => 128,
                "triple" => 192,
                "quad" => 256,
                "eight" => 512,
                "pairunaligned" => 129,
                "long" => 1024,
                "unaligned" => 1025,
                "huge" => 1 << 20,
                "mixed" if i.is_multiple_of(16) => 4096,
                "mixed" => [1, 12, 17, 63, 65, 257][i % 6],
                _ => unreachable!(),
            };
            at
        })
        .collect();
    let mut elapsed = Duration::ZERO;
    let mut identity = (0, 0);
    for _ in 0..iterations {
        let storage = LinkStorage::new();
        let start = Instant::now();
        let mut builder = OrderedRadix::new(compact, starts.len());
        for (i, &at) in starts.iter().enumerate() {
            builder.push(i as u32, black_box(at));
        }
        let map = builder.finish(black_box(&storage));
        elapsed += start.elapsed();
        identity = fingerprint(map);
        black_box(map);
    }
    println!(
        "{{\"ns\":{},\"fragments\":{count},\"buckets\":{},\"fingerprint\":{}}}",
        elapsed.as_nanos(),
        identity.0,
        identity.1
    );
}

//! Complete GSI parsing and destruction; fixture creation/encoding are untimed.
use bald_pdb_globals::globals::GlobalsHash;
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn fixture(count: usize, shape: &str) -> Vec<u8> {
    let indices: Vec<_> = (0..4096)
        .filter(|b| match shape {
            "single" => *b == 0,
            "sparse" => b % 257 == 0,
            "striped" => b % 2 == 0,
            "nearfull" => b % 32 != 0,
            "unclaimed" => false,
            _ => true,
        })
        .take(count)
        .collect();
    let buckets = indices.len();
    let mut out = Vec::new();
    for word in [
        u32::MAX,
        0xeffe0000u32 + 19990810,
        (count * 8) as u32,
        516 + (buckets * 4) as u32,
    ] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for i in 0..count {
        out.extend_from_slice(&((i as u32).wrapping_mul(7919) + 1).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    let mut bitmap = [0u32; 129];
    for &b in &indices {
        bitmap[b / 32] |= 1 << (b % 32);
    }
    for word in bitmap {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for i in 0..buckets {
        out.extend_from_slice(&((count * i / buckets * 12) as u32).to_le_bytes());
    }
    out
}
fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("16384-dense");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let input = if let Some(index) = case.strip_prefix("native-") {
        let root = std::env::var("BALD_GSI_REPLAYS").expect("set GSI replay directory");
        std::fs::read(format!("{root}/{index}.bin")).unwrap()
    } else {
        let (count, shape) = case.split_once('-').unwrap();
        fixture(count.parse().unwrap(), shape)
    };
    let parsed = GlobalsHash::parse(&input);
    let (encoded, outcome) = match parsed.as_ref() {
        Ok(parsed) => {
            let encoded = parsed.encode().unwrap();
            assert_eq!(encoded, input);
            (encoded, "ok")
        }
        Err(error) => {
            assert!(case.ends_with("unclaimed"));
            assert_eq!(error.to_string(), "unreachable globals hash records");
            (error.to_string().into_bytes(), "error")
        }
    };
    let fingerprint = encoded
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for _ in 0..iterations {
        drop(black_box(GlobalsHash::parse(black_box(&input))));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"outcome\":\"{outcome}\",\"input_bytes\":{},\"output_bytes\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        input.len(),
        encoded.len()
    );
}

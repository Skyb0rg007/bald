//! Construction only; input generation and membership validation are untimed.
use bald_input_types::GlobalId;
use bald_layout_types::GlobalSet;
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("4096-262144-sequential");
    let parts: Vec<_> = case.split('-').collect();
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let (indices, globals) = if parts[0] == "real" {
        let data = std::fs::read(format!(
            "target/component-global-set-2026-10-24/{}.bin",
            parts[1]
        ))
        .unwrap();
        let globals = u64::from_le_bytes(data[..8].try_into().unwrap()) as usize;
        let (records, tail) = data[8..].as_chunks::<4>();
        assert!(tail.is_empty());
        let indices = records
            .iter()
            .map(|b| GlobalId::from_u32(u32::from_le_bytes(*b)))
            .collect::<Vec<_>>();
        (indices, globals)
    } else {
        let members: usize = parts[0].parse().unwrap();
        let globals: usize = parts[1].parse().unwrap();
        let mut indices: Vec<_> = (0..members)
            .map(|i| {
                GlobalId::from_usize_unchecked(if parts[2] == "duplicate" {
                    0
                } else {
                    i * globals / members
                })
            })
            .collect();
        if parts[2] == "shuffled" {
            let mut state = 0x1234abcd5678ef90u64;
            for i in (1..indices.len()).rev() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                indices.swap(i, state as usize % (i + 1));
            }
        }
        (indices, globals)
    };
    let mut expected: Vec<_> = indices.iter().map(|id| id.index()).collect();
    expected.sort_unstable();
    expected.dedup();
    let set = GlobalSet::from_slice(&indices, globals);
    let dense = matches!(&set, GlobalSet::Dense(_));
    let mut actual: Vec<_> = set.iter().map(|id| id.index()).collect();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    for &id in &indices {
        assert!(set.contains(&id));
    }
    for i in (0..globals).step_by((globals / 256).max(1)) {
        assert_eq!(
            set.contains(&GlobalId::from_usize_unchecked(i)),
            expected.binary_search(&i).is_ok()
        );
    }
    let fingerprint = expected
        .iter()
        .fold(0u64, |h, &i| h.wrapping_mul(31).wrapping_add(i as u64));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(GlobalSet::from_slice(
            black_box(&indices),
            black_box(globals),
        ));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"members\":{},\"globals\":{globals},\"dense\":{dense},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        indices.len()
    );
}

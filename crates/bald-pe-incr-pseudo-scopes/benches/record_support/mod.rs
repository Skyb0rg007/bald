//! Clone consumed input, record the entire scope proof and drop the result.
use bald_pe_incr_pseudo_scopes::{View, record};
use std::{collections::BTreeMap, hint::black_box, time::Instant};
fn fixture(count: usize, width: usize, shape: &str) -> BTreeMap<u32, Vec<u128>> {
    (0..count)
        .map(|owner| {
            let keys = (0..if shape == "sparse" && owner % 4 != 0 {
                0
            } else {
                width
            })
                .map(|j| {
                    let index = match shape {
                        "shared" => (j * 7) % width,
                        "duplicates" => j % width.min(4),
                        "sparse" => (owner * 17 + j * 7) % (count * width).min(256),
                        _ => owner * width + (j * 7) % width,
                    };
                    (1u128 << 100) + index as u128
                })
                .collect();
            (owner as u32, keys)
        })
        .collect()
}
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let width: usize = parts[1].parse().unwrap();
    let n: usize = args[2].parse().unwrap();
    let scopes = fixture(count, width, parts[2]);
    let objects = count as u32 + 3;
    let expected = record(objects, scopes.clone()).unwrap();
    let view = View::parse(&expected).unwrap();
    let mut users: BTreeMap<u128, Vec<u32>> = BTreeMap::new();
    for (&owner, keys) in &scopes {
        let mut keys = keys.clone();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(view.owner(owner), Some(keys.clone()));
        for key in keys {
            users.entry(key).or_default().push(owner);
        }
    }
    for (&key, owners) in &users {
        assert_eq!(view.users(key).as_ref(), Some(owners));
    }
    assert_eq!(view.users(u128::MAX), Some(Vec::new()));
    drop(users);
    let fingerprint = twox_hash::XxHash3_128::oneshot(&expected);
    let length = expected.len();
    if args.get(3).is_some_and(|arg| arg == "capacity") {
        println!(
            "{{\"length\":{length},\"capacity\":{}}}",
            expected.capacity()
        );
        return;
    }
    let begin = Instant::now();
    for _ in 0..n {
        let input = black_box(&scopes).clone();
        black_box(record(black_box(objects), black_box(input)));
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(record(objects, scopes.clone()).unwrap(), expected);
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{n},\"ns\":{ns},\"fingerprint\":{fingerprint},\"length\":{length}}}"
    );
}

//! Whole proof recording; fixture construction and decoded checks are untimed.
use bald_pe_guard_proof::Proof;
use std::{collections::BTreeMap, hint::black_box, time::Instant};
type Tables = [Vec<(u32, u32)>; 5];
fn fixture(count: usize, width: usize, shape: &str, kinds: usize) -> (Tables, Tables) {
    let mut owners: Tables = std::array::from_fn(|_| Vec::new());
    let mut counts: Tables = std::array::from_fn(|_| Vec::new());
    let pool = (count * width).max(1);
    for kind in 0..kinds {
        for owner in 0..count {
            for j in 0..width {
                let index = owner * width + (j * 7) % width;
                let rva = match shape {
                    "shared" | "rooted" => {
                        0x1000 + ((owner * 7 + j * 17) % pool.min(512)) as u32 * 16
                    }
                    "sparse" => (index as u64 * u64::from(u32::MAX) / pool as u64) as u32,
                    _ => 0x1000 + index as u32 * 16,
                } ^ ((kind as u32) << 20);
                owners[kind].push((owner as u32, rva));
            }
        }
        if shape == "rooted" {
            for j in 0..width {
                let rva = if j % 2 == 0 {
                    0x1000 + (j % pool.min(512)) as u32 * 16
                } else {
                    u32::MAX - j as u32
                };
                owners[kind].push((u32::MAX, rva ^ ((kind as u32) << 20)));
            }
        }
        let mut map = BTreeMap::new();
        for &(_, rva) in &owners[kind] {
            *map.entry(rva).or_insert(0u32) += 1;
        }
        counts[kind] = map.into_iter().collect();
    }
    (owners, counts)
}
fn record(owners: &Tables, counts: &Tables) -> Proof<'static> {
    Proof::record(
        std::array::from_fn(|i| owners[i].as_slice()),
        std::array::from_fn(|i| counts[i].as_slice()),
    )
}
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let n: usize = args[2].parse().unwrap();
    let (owners, counts) = fixture(
        parts[0].parse().unwrap(),
        parts[1].parse().unwrap(),
        parts[2],
        parts[3].parse().unwrap(),
    );
    let expected = record(&owners, &counts);
    let view = Proof::borrowed(expected.bytes()).unwrap();
    for kind in 0..5 {
        let table = view.table(kind).unwrap();
        let mut at = 0;
        while at < owners[kind].len() {
            let owner = owners[kind][at].0;
            let end = at + owners[kind][at..].partition_point(|row| row.0 == owner);
            let mut values: Vec<_> = owners[kind][at..end].iter().map(|row| row.1).collect();
            values.sort_unstable();
            assert_eq!(table.owner(owner).unwrap().values(), Some(values));
            at = end;
        }
        let mut wanted: Vec<_> = counts[kind]
            .iter()
            .step_by(127)
            .map(|r| r.0)
            .chain([0, u32::MAX])
            .collect();
        wanted.sort_unstable();
        wanted.dedup();
        let answers: Vec<_> = wanted
            .iter()
            .map(|rva| {
                counts[kind]
                    .binary_search_by_key(rva, |r| r.0)
                    .map_or(0, |i| counts[kind][i].1)
            })
            .collect();
        assert_eq!(table.counts(&wanted), Some(answers));
    }
    if args.get(3).is_some_and(|s| s == "dump") {
        use std::io::Write;
        std::io::stdout().write_all(expected.bytes()).unwrap();
        return;
    }
    let fingerprint = twox_hash::XxHash3_128::oneshot(expected.bytes());
    let length = expected.bytes().len();
    let begin = Instant::now();
    for _ in 0..n {
        black_box(record(black_box(&owners), black_box(&counts)));
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(record(&owners, &counts).bytes(), expected.bytes());
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{n},\"ns\":{ns},\"fingerprint\":{fingerprint},\"length\":{length}}}"
    );
}

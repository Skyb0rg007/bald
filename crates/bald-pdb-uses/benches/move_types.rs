//! Decode, update type-use counts and destroy the patch state and retirement set.
use bald_codeview_types::{FIRST, Index, Map, Space};
use bald_pdb_uses::uses::{Uses, encode};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let shape = fields[1];
    let layout = fields[2];
    let iterations: usize = args[2].parse().unwrap();
    let len = if layout == "dups" {
        count.min(8)
    } else {
        count
    };
    let records: Vec<_> = (0..count)
        .map(|i| match layout {
            "ids" => Index {
                space: Space::Id,
                value: FIRST + i as u32,
            },
            "sentinels" => Index {
                space: Space::Type,
                value: u32::MAX,
            },
            "mixed" if i % 5 == 0 => Index {
                space: Space::Type,
                value: u32::MAX,
            },
            "mixed" if i % 5 == 1 => Index {
                space: Space::Id,
                value: u32::MAX,
            },
            "mixed" if i % 5 == 2 => Index {
                space: Space::Id,
                value: 0,
            },
            _ => Index {
                space: Space::Type,
                value: FIRST + (i % len) as u32,
            },
        })
        .collect();
    let empty = Map::embedded(vec![]);
    let map = Map::embedded(records);
    let old = if shape == "append" { &empty } else { &map };
    let new = if shape == "retire" { &empty } else { &map };
    let mut counts = vec![0u16; if shape == "append" { 0 } else { len }];
    for index in old
        .records
        .iter()
        .filter(|i| i.space == Space::Type && i.value != u32::MAX)
    {
        counts[(index.value - FIRST) as usize] += 1;
    }
    for count in &mut counts {
        *count = if layout == "hot" {
            u16::MAX
        } else {
            (*count).max(1)
        };
    }
    let [type_file, global_file] = encode([7; 16], &counts, &[]);
    let run = || {
        let mut uses =
            Uses::decode(black_box(&type_file), black_box(&global_file), &[7; 16]).unwrap();
        let gone = uses
            .move_types(black_box(old), black_box(new), black_box(len))
            .unwrap();
        (uses, gone)
    };
    let (mut check, gone) = run();
    let mut expected = counts.clone();
    expected.resize(len, 0);
    for index in old
        .records
        .iter()
        .filter(|i| i.space == Space::Type && i.value != u32::MAX)
    {
        let count = &mut expected[(index.value - FIRST) as usize];
        if *count != u16::MAX {
            *count -= 1;
        }
    }
    for index in new
        .records
        .iter()
        .filter(|i| i.space == Space::Type && i.value != u32::MAX)
    {
        let count = &mut expected[(index.value - FIRST) as usize];
        *count = count.saturating_add(1);
    }
    let mut retired: Vec<_> = gone.into_iter().collect();
    retired.sort_unstable();
    let mut expected_retired: Vec<_> = old
        .records
        .iter()
        .filter(|i| {
            i.space == Space::Type
                && i.value != u32::MAX
                && expected[(i.value - FIRST) as usize] == 0
        })
        .map(|i| i.value)
        .collect();
    expected_retired.sort_unstable();
    expected_retired.dedup();
    assert_eq!(retired, expected_retired);
    for (i, count) in expected.into_iter().enumerate() {
        assert_eq!(check.type_count(FIRST + i as u32), count);
    }
    let mut fingerprint = 0u64;
    for (writes, len) in check.writes([9; 16]) {
        for byte in len
            .to_le_bytes()
            .into_iter()
            .chain((writes.len() as u64).to_le_bytes())
        {
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(byte));
        }
        for (at, bytes) in writes {
            for byte in at
                .to_le_bytes()
                .into_iter()
                .chain((bytes.len() as u64).to_le_bytes())
                .chain(bytes)
            {
                fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(byte));
            }
        }
    }
    for index in retired {
        for byte in index.to_le_bytes() {
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(byte));
        }
    }
    drop(check);
    for _ in 0..3 {
        black_box(run());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "case={case} iterations={iterations} fingerprint={fingerprint} ns={}",
        start.elapsed().as_nanos()
    );
}

use bald_codeview_reindex::replay;
use bald_codeview_types::{FIRST, Index, Map, Records, Space};
use std::{hint::black_box, time::Instant};

fn record(space: usize, index: usize) -> Vec<u8> {
    let mut bytes = vec![0, 0];
    let kind: u16 = if space == 0 { 0x150a } else { 0x1605 };
    bytes.extend_from_slice(&kind.to_le_bytes());
    bytes.extend_from_slice(&(if space == 0 { 0x74u32 } else { 0 }).to_le_bytes());
    bytes.extend_from_slice(format!("type_{index}").as_bytes());
    bytes.push(0);
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0xf1);
    }
    let len = u16::try_from(bytes.len() - 2).unwrap();
    bytes[..2].copy_from_slice(&len.to_le_bytes());
    bytes
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("middle-65536");
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(10);
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let (start, end, added) = match shape {
        "prefix" => (count, count, 0),
        "suffix" => (0, 0, 0),
        "middle" => (count / 2, count * 3 / 4, count / 32),
        _ => panic!("unknown shape"),
    };
    let mut old = [Records::default(), Records::default()];
    let mut baseline = 4u32.to_le_bytes().to_vec();
    let mut indices = Vec::new();
    for (space, records) in old.iter_mut().enumerate() {
        for i in 0..count {
            let bytes = record(space, i);
            records.push(&bytes).unwrap();
            if (start..end).contains(&i) {
                baseline.extend_from_slice(&bytes);
                indices.push(Index {
                    space: if space == 0 { Space::Type } else { Space::Id },
                    value: FIRST + i as u32,
                });
            }
        }
    }
    let map = Map::embedded(indices);
    let mut raw = baseline.clone();
    for space in 0..2 {
        for i in count..count + added {
            raw.extend_from_slice(&record(space, i));
        }
    }
    let previous = [
        (0..count).map(|i| FIRST + i as u32).collect(),
        (0..count).map(|i| FIRST + i as u32).collect(),
    ];
    let run = || {
        replay(
            black_box(&raw),
            &baseline,
            &map,
            &old,
            &previous,
            [start; 2],
            [end; 2],
        )
        .unwrap()
    };
    let output = run();
    assert_eq!(output.after, [end + added; 2]);
    for records in &output.records {
        assert_eq!(records.len(), count + added);
    }
    let mut fingerprint = 0u64;
    let mut hash = |bytes: &[u8]| {
        for &byte in bytes {
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(byte));
        }
    };
    for records in &output.records {
        hash(&records.bytes);
        for offset in &records.offsets {
            hash(&offset.to_le_bytes());
        }
    }
    for values in &output.mapping {
        for value in values {
            hash(&value.to_le_bytes());
        }
    }
    for index in output.local.records.iter() {
        hash(&index.value.to_le_bytes());
        hash(&[u8::from(index.space == Space::Id)]);
    }
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

//! Complete archive parse and teardown, fixtures/fingerprints outside the timer.
use bald_coff_archive::Archive;
use bald_input_name::stable_input_name;
use bald_test_support_codecs::fixtures::archive_member;
use std::{collections::BTreeMap, hint::black_box, time::Instant};
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("rustc-4096-64");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(30);
    let fields: Vec<_> = case.split('-').collect();
    let shape = fields[0];
    let count: usize = fields[1].parse().unwrap();
    let length: usize = fields[2].parse().unwrap();
    let names: Vec<_> = (0..count)
        .map(|i| {
            let group = if shape == "shared" || shape == "borrowshared" {
                i / 3
            } else if shape == "same" {
                0
            } else {
                i
            };
            let mut head = format!("member_{group:08x}");
            let tail = match shape {
                "rustc" | "shared" => format!(".unit.{:07x}.rcgu.o", i % 0xfffffff),
                "temp" => "/rustcABC123/symbols.o".to_owned(),
                _ => ".o".to_owned(),
            };
            head.extend(std::iter::repeat_n(
                'x',
                length.saturating_sub(head.len() + tail.len()),
            ));
            head + &tail
        })
        .collect();
    assert!(names.iter().all(|name| name.len() == length));
    if shape == "same" {
        assert!(names.windows(2).all(|pair| pair[0] == pair[1]));
    }
    let mut table = Vec::new();
    let mut offsets = Vec::new();
    for name in &names {
        offsets.push(table.len());
        table.extend_from_slice(name.as_bytes());
        table.push(0);
    }
    let mut bytes = b"!<arch>\n".to_vec();
    archive_member(&mut bytes, "//", &table);
    for offset in offsets {
        archive_member(&mut bytes, &format!("/{offset}"), b"object");
    }
    let mut expected: Vec<_> = names
        .iter()
        .map(|name| stable_input_name(name).into_owned())
        .collect();
    let counts: BTreeMap<String, usize> =
        expected.iter().fold(BTreeMap::new(), |mut counts, name| {
            *counts.entry(name.clone()).or_default() += 1;
            counts
        });
    for name in &mut expected {
        if counts[name] > 1 {
            name.clear();
        }
    }
    drop(counts);
    drop(names);
    drop(table);
    let parsed = Archive::parse(&bytes).unwrap();
    assert_eq!(parsed.names.len(), count + 1);
    for (name, expected) in parsed.names[1..].iter().zip(&expected) {
        assert_eq!(name.as_ref(), expected);
    }
    let fingerprint = parsed
        .names
        .iter()
        .flat_map(|name| name.bytes())
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let owned = parsed
        .names
        .iter()
        .filter(|name| matches!(name, std::borrow::Cow::Owned(_)))
        .count();
    drop(parsed);
    drop(expected);
    for _ in 0..3 {
        black_box(Archive::parse(&bytes).unwrap());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(Archive::parse(black_box(&bytes)).unwrap());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"bytes\":{},\"members\":{count},\"owned\":{owned},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        bytes.len()
    );
}

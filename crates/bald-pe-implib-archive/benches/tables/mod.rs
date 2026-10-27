//! Complete archive writing and teardown; parser checks and fixtures untimed.
use bald_coff_archive::{Archive, Member};
use bald_pe_implib_archive::write_named;
use std::{hint::black_box, time::Instant};

pub fn run() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("sorted-4096-256");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(50);
    let parts: Vec<_> = case.split('-').collect();
    let shape = parts[0];
    let count: usize = parts[1].parse().unwrap();
    let length: usize = parts[2].parse().unwrap();
    let member_count = count.div_ceil(2);
    let members: Vec<_> = (0..member_count)
        .map(|i| {
            vec![
                1 + (i % 251) as u8;
                if shape == "bodies" {
                    4096 + i % 2
                } else {
                    6 + i % 2
                }
            ]
        })
        .collect();
    let mut symbols: Vec<_> = (0..count)
        .map(|i| {
            let group = if shape == "duplicates" { i / 3 } else { i };
            let mut name = format!("symbol_{group:08x}").into_bytes();
            name.resize(length, b'x');
            name.truncate(length);
            (name, i / 2)
        })
        .collect();
    if shape == "reverse" {
        symbols.reverse();
    } else if shape == "random" {
        symbols.sort_by_key(|(_, member)| (*member as u64).wrapping_mul(0x9e3779b97f4a7c15));
    }
    let names: Vec<_> = if shape == "named" {
        (0..member_count)
            .step_by(3)
            .map(|i| (i, format!("directory/own_member_{i:08x}.o")))
            .collect()
    } else {
        vec![]
    };
    let dll = if shape == "named" {
        "library_with_a_long_name.dll"
    } else {
        "example.dll"
    };
    let run = || {
        write_named(
            black_box(dll.as_bytes()),
            black_box(&members),
            black_box(&names),
            black_box(&symbols),
        )
        .unwrap()
    };
    let output = run();
    let archive = Archive::parse(&output).unwrap();
    let parsed_members: Vec<_> = archive
        .members
        .iter()
        .filter_map(|(offset, member)| match member {
            Member::Coff(body) => Some((*offset, *body)),
            Member::Meta => None,
            Member::Thin(_) | Member::Import(_) => panic!("unexpected member kind"),
        })
        .collect();
    assert_eq!(parsed_members.len(), members.len());
    for ((_, body), expected) in parsed_members.iter().zip(&members) {
        assert_eq!(*body, expected);
    }
    let mut expected: Vec<_> = symbols
        .iter()
        .map(|(name, member)| (name.as_slice(), parsed_members[*member].0))
        .collect();
    // The reader preserves the first index's input order. Its flag only
    // records the presence of a COFF second linker member.
    assert_eq!(archive.index, expected);
    assert!(archive.sorted_index);
    let header = archive.members[1].0 as usize;
    let size: usize = std::str::from_utf8(&output[header + 48..header + 58])
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let second = &output[header + 60..header + 60 + size];
    let word = |at| u32::from_le_bytes(second[at..at + 4].try_into().unwrap());
    assert_eq!(word(0) as usize, members.len());
    for (i, &(offset, _)) in parsed_members.iter().enumerate() {
        assert_eq!(u64::from(word(4 + i * 4)), offset);
    }
    assert_eq!(word(4 + members.len() * 4) as usize, symbols.len());
    expected.sort_by(|a, b| a.0.cmp(b.0));
    let numbers = 8 + members.len() * 4;
    let mut cursor = numbers + symbols.len() * 2;
    for (i, &(name, offset)) in expected.iter().enumerate() {
        let at = numbers + i * 2;
        let number = u16::from_le_bytes(second[at..at + 2].try_into().unwrap()) as usize;
        assert!(number > 0 && number <= members.len());
        assert_eq!(u64::from(word(4 + (number - 1) * 4)), offset);
        assert_eq!(&second[cursor..cursor + name.len()], name);
        cursor += name.len();
        assert_eq!(second[cursor], 0);
        cursor += 1;
    }
    assert_eq!(cursor, second.len());
    let bytes = output.len();
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(expected);
    drop(parsed_members);
    drop(archive);
    drop(output);
    for _ in 0..3 {
        black_box(run());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"bytes\":{bytes},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

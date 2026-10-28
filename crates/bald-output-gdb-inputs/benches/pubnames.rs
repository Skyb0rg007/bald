//! Collect pubnames units from a synthetic ELF object; setup is untimed.
use bald_elf_types::Arch;
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::SymbolValue;
use bald_output_gdb_inputs::collect;
use std::{hint::black_box, time::Instant};

fn put(bytes: &mut [u8], at: usize, width: usize, value: u64) {
    bytes[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
}

fn object(units: usize, order: &str) -> Vec<u8> {
    let strings = b"\0.shstrtab\0.debug_gnu_pubnames\0.symtab\0.rela.debug_gnu_pubnames\0";
    let pub_start = (384 + strings.len()).next_multiple_of(8);
    let symbols = (pub_start + units * 18).next_multiple_of(8);
    let relas = symbols + 24;
    let mut bytes = vec![0; relas + units * 24];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, width, value) in [
        (16, 2, 1),
        (18, 2, 62),
        (20, 4, 1),
        (40, 8, 64),
        (52, 2, 64),
        (58, 2, 64),
        (60, 2, 5),
        (62, 2, 1),
    ] {
        put(&mut bytes, at, width, value);
    }
    bytes[384..384 + strings.len()].copy_from_slice(strings);
    for (index, name, kind, offset, size, link, info, alignment, stride) in [
        (1, 1, 3, 384, strings.len(), 0, 0, 1, 0),
        (2, 11, 1, pub_start, units * 18, 0, 0, 1, 0),
        (3, 31, 2, symbols, 24, 1, 1, 8, 24),
        (4, 39, 4, relas, units * 24, 3, 2, 8, 24),
    ] {
        let at = 64 + index * 64;
        for (field, width, value) in [
            (0, 4, name),
            (4, 4, kind),
            (24, 8, offset),
            (32, 8, size),
            (40, 4, link),
            (44, 4, info),
            (48, 8, alignment),
            (56, 8, stride),
        ] {
            put(&mut bytes, at + field, width, value as u64);
        }
    }
    for i in 0..units {
        let at = pub_start + i * 18;
        put(&mut bytes, at, 4, 14);
        put(&mut bytes, at + 4, 2, 2);
        put(&mut bytes, at + 10, 4, 128);
        let index = match order {
            "unsorted" => units - i - 1,
            "shuffled" => i * 163 % units,
            _ => i,
        };
        put(&mut bytes, relas + i * 24, 8, (index * 18 + 6) as u64);
        put(&mut bytes, relas + i * 24 + 8, 8, 10); // R_X86_64_32, symbol 0.
        put(&mut bytes, relas + i * 24 + 16, 8, (index * 128) as u64);
    }
    bytes
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("large");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20);
    let units = match case {
        "single" => 1,
        "medium" | "unsorted" | "shuffled" => 1024,
        "large" => 65_536,
        _ => panic!("unknown case"),
    };
    let bytes = object(units, case);
    let storage = LinkStorage::new();
    let obj = parse_object(&storage, "pubnames.o", &bytes).unwrap();
    let files = [&*obj];
    let values = [SymbolValue::ZERO];
    let values = [&values[..]];
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    pool.install(|| {
        let result = collect(&files, &[], &values, &[&[0]], Arch::X86_64).unwrap();
        assert_eq!(result.names.len(), units);
        assert!(result.types.is_empty());
        for (i, unit) in result.names.iter().enumerate() {
            assert_eq!(unit.unit_offset, i as u64 * 128);
            assert_eq!(unit.bytes.len(), 18);
        }
        black_box(collect(&files, &[], &values, &[&[0]], Arch::X86_64).unwrap());
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(collect(black_box(&files), &[], &values, &[&[0]], Arch::X86_64).unwrap());
        }
        println!("{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"units\":{units},\"last_offset\":{}}}", start.elapsed().as_nanos(), result.names.last().unwrap().unit_offset);
    });
}

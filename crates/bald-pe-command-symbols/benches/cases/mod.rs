//! Full LTO-reference redirection; fixture construction and parsing untimed.
use bald_coff::CoffObject;
use bald_pe_command_symbols::redirect::redirect_definitions;
use rustc_hash::FxHashMap;
use std::{hint::black_box, time::Instant};

fn put32(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

pub fn run() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("normal-256-4096-8");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20);
    let parts: Vec<_> = case.split('-').collect();
    let shape = parts[0];
    let count: usize = parts[1].parse().unwrap();
    let relocations: usize = parts[2].parse().unwrap();
    let length: usize = parts[3].parse().unwrap();
    assert!(length >= 8);
    let names: Vec<_> = (0..count)
        .map(|i| {
            let mut name = vec![b'n'; length - 8];
            name.extend_from_slice(format!("{i:08x}").as_bytes());
            name
        })
        .chain(std::iter::once(b"unwrapped".to_vec()))
        .collect();
    let wrapped: FxHashMap<Vec<u8>, Vec<u8>> = names[..count]
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let mut key = name.clone();
            if shape == "cold" {
                key.push(b'?');
            }
            let target = if shape == "aliases" {
                &names[i / 4]
            } else {
                name
            };
            let mut value = b"__wrap_".to_vec();
            value.extend_from_slice(target);
            (key, value)
        })
        .collect();
    let big = shape == "big";
    let header = if big { 56 } else { 20 };
    let record_size = if big { 20 } else { 18 };
    let overflow = relocations >= 65535;
    let raw = header + 40;
    let relocs = raw + 4;
    let table = relocs + (relocations + usize::from(overflow)) * 10;
    let mut bytes = vec![0; table + names.len() * record_size];
    if big {
        bytes[..8].copy_from_slice(&[0, 0, 255, 255, 2, 0, 100, 134]);
        bytes[12..28].copy_from_slice(&[
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4,
            0xdc, 0xb8,
        ]);
        put32(&mut bytes, 44, 1);
        put32(&mut bytes, 48, table);
        put32(&mut bytes, 52, names.len());
    } else {
        bytes[..4].copy_from_slice(&[100, 134, 1, 0]);
        put32(&mut bytes, 8, table);
        put32(&mut bytes, 12, names.len());
    }
    bytes[header..header + 5].copy_from_slice(b".text");
    put32(&mut bytes, header + 16, 4);
    put32(&mut bytes, header + 20, raw);
    put32(&mut bytes, header + 24, relocs);
    let count_field = if overflow { 65535 } else { relocations as u16 };
    bytes[header + 32..header + 34].copy_from_slice(&count_field.to_le_bytes());
    put32(
        &mut bytes,
        header + 36,
        0x60000020 | if overflow { 0x01000000 } else { 0 },
    );
    if overflow {
        put32(&mut bytes, relocs, relocations + 1);
    }
    let target = |i: usize| {
        if count == 0 || (shape == "miss" && i.is_multiple_of(2)) {
            count
        } else if shape == "repeat" {
            count - 1
        } else {
            i.wrapping_mul(37) % count
        }
    };
    for i in 0..relocations {
        let at = relocs + (i + usize::from(overflow)) * 10;
        put32(&mut bytes, at + 4, target(i));
        bytes[at + 8..at + 10].copy_from_slice(&4u16.to_le_bytes());
    }
    let mut strings = 4u32.to_le_bytes().to_vec();
    for (i, name) in names.iter().enumerate() {
        let at = table + i * record_size;
        if name.len() <= 8 {
            bytes[at..at + name.len()].copy_from_slice(name);
        } else {
            put32(&mut bytes, at + 4, strings.len());
            strings.extend_from_slice(name);
            strings.push(0);
        }
        bytes[at + 12] = 1;
        bytes[at + record_size - 2] = 2;
    }
    let size = strings.len();
    put32(&mut strings, 0, size);
    bytes.extend_from_slice(&strings);
    let run = || redirect_definitions(black_box(&bytes), black_box(&wrapped));
    let output = run();
    assert_eq!(output.is_some(), count != 0 && shape != "cold");
    let rewritten = output.as_deref().unwrap_or(&bytes);
    let object = CoffObject::parse("fixture.obj", rewritten).unwrap();
    assert_eq!(object.relocs(0).len(), relocations);
    for (i, relocation) in object.relocs(0).enumerate() {
        let original = &names[target(i)];
        let expected = wrapped.get(original).unwrap_or(original);
        assert_eq!(
            object.symbol_name(&object.symbols[relocation.symbol.index()]),
            expected
        );
    }
    let size = output.as_ref().map_or(0, Vec::len);
    let fingerprint = output
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(object);
    drop(output);
    for _ in 0..3 {
        black_box(run());
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"bytes\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

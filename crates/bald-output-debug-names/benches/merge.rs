use bald_binary_read::endian::Endian;
use bald_output_debug_names::merge;
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn leb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 127) as u8;
        value >>= 7;
        out.push(byte | if value == 0 { 0 } else { 128 });
        if value == 0 {
            break;
        }
    }
}

fn input(
    count: usize,
    shapes: usize,
    rich: bool,
    endian: Endian,
    spelling: &str,
) -> (Vec<u8>, Vec<u8>) {
    let mut abbreviations = Vec::new();
    for shape in 0..shapes {
        leb(&mut abbreviations, shape as u64 + 1);
        leb(&mut abbreviations, 0x2e + shape as u64);
        for (index, form) in [(3, 0x13), (1, 0x0b)].into_iter().chain(
            rich.then_some([
                (5, 0x07),
                (6, 0x06),
                (7, 0x05),
                (8, 0x0b),
                (9, 0x0f),
                (10, 0x19),
            ])
            .into_iter()
            .flatten(),
        ) {
            leb(&mut abbreviations, index);
            leb(&mut abbreviations, form);
        }
        abbreviations.extend_from_slice(&[0, 0]);
    }
    abbreviations.push(0);
    let mut strings = Vec::new();
    let mut string_offsets = Vec::new();
    let mut entry_offsets = Vec::new();
    let mut pool = Vec::new();
    for i in 0..count {
        string_offsets.push(strings.len() as u32);
        let name = format!("symbol_{i:08x}");
        match spelling {
            "long64" => strings.extend_from_slice(&[b'A'; 49]),
            "long256" => strings.extend_from_slice(&[b'Z'; 241]),
            "nonascii" => strings.extend_from_slice(&[0xc3, 0x84]),
            _ => {}
        }
        if spelling == "one" {
            strings.push(b'x');
        } else {
            strings.extend_from_slice(name.as_bytes());
        }
        strings.push(0);
        entry_offsets.push(pool.len() as u32);
        leb(&mut pool, (i % shapes + 1) as u64);
        pool.extend_from_slice(&endian.bytes32(i as u32 * 16));
        pool.push(0);
        if rich {
            pool.extend_from_slice(&endian.bytes64(i as u64));
            pool.extend_from_slice(&endian.bytes32(i as u32));
            pool.extend_from_slice(&endian.bytes16(i as u16));
            pool.push(i as u8);
            leb(&mut pool, i as u64 * 4096);
        }
        pool.push(0);
    }
    let mut bytes = vec![0; 4];
    bytes.extend_from_slice(&endian.bytes16(5));
    bytes.extend_from_slice(&[0, 0]);
    let bucket_count = u32::from(spelling == "nonascii");
    for word in [
        1,
        0,
        0,
        bucket_count,
        count as u32,
        abbreviations.len() as u32,
        0,
        0,
    ] {
        bytes.extend_from_slice(&endian.bytes32(word));
    }
    if bucket_count != 0 {
        bytes.extend_from_slice(&endian.bytes32(1));
        for i in 0..count {
            bytes.extend_from_slice(&endian.bytes32(i as u32));
        }
    }
    for offset in string_offsets.into_iter().chain(entry_offsets) {
        bytes.extend_from_slice(&endian.bytes32(offset));
    }
    bytes.extend_from_slice(&abbreviations);
    bytes.extend_from_slice(&pool);
    let length = bytes.len() as u32 - 4;
    bytes[..4].copy_from_slice(&endian.bytes32(length));
    (bytes, strings)
}

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("rich");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(20);
    let (count, shapes, rich, endian) = match case {
        "empty" => (0, 1, false, Endian::Little),
        "tiny" => (1, 1, false, Endian::Little),
        "few" => (8, 1, false, Endian::Little),
        "units" => (64, 4, true, Endian::Little),
        "nonascii-big" => (16384, 1, false, Endian::Big),
        "native-small" | "native-large" => (0, 1, false, Endian::Little),
        "short" | "long64" | "long256" | "one" | "nonascii" => (16384, 1, false, Endian::Little),
        "rich" => (16384, 1, true, Endian::Little),
        "diverse" => (16384, 256, true, Endian::Little),
        "unique" => (1024, 1024, true, Endian::Little),
        "small" => (64, 4, true, Endian::Little),
        "big" => (16384, 16, true, Endian::Big),
        _ => panic!("unknown case: {case}"),
    };
    let spelling = if case == "nonascii-big" {
        "nonascii"
    } else {
        case
    };
    let (mut bytes, mut strings) = input(count, shapes, rich, endian, spelling);
    if case == "units" {
        bytes = bytes.repeat(256);
    } else if case.starts_with("native-") {
        let directory = std::env::var("BALD_DEBUG_WORDS_REPLAY").expect("set replay directory");
        bytes = std::fs::read(format!("{directory}/{case}.names")).unwrap();
        strings = std::fs::read(format!("{directory}/{case}.strings")).unwrap();
    }
    let output = merge(&bytes, &strings, endian).unwrap();
    let size = output.len();
    let fingerprint = output.iter().fold(0u64, |hash, &byte| {
        hash.wrapping_mul(31).wrapping_add(u64::from(byte))
    });
    // Re-read the generated tables; abbreviation codes may be reassigned
    // when the name order changes, so a second merge need not be identical.
    assert!(!merge(&output, &strings, endian).unwrap().is_empty());
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(merge(black_box(&bytes), black_box(&strings), endian).unwrap());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

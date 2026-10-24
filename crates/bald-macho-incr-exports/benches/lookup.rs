use bald_macho_dyld::{Export, encode_exports};
use bald_macho_incr_exports::flags;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("flat-hit-4096");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(100);
    let fields: Vec<_> = case.split('-').collect();
    let count: usize = fields[2].parse().unwrap();
    let names: Vec<Vec<u8>> = (0..count)
        .map(|i| match fields[0] {
            "flat" => format!("_symbol_{i:08x}").into_bytes(),
            "long" => format!("{}symbol_{i:08x}", "_ZN17component_name".repeat(12)).into_bytes(),
            "wide" => format!("{}symbol_{i:08x}", char::from(33 + (i % 94) as u8)).into_bytes(),
            _ => panic!("unknown shape"),
        })
        .collect();
    let trie = encode_exports(
        names
            .iter()
            .enumerate()
            .map(|(i, name)| Export {
                name,
                addr: 0x4000 + i as u64 * 16,
                weak: i % 3 == 0,
                thread_local: false,
                absolute: false,
                reexport: None,
            })
            .collect(),
    );
    let queries: Vec<_> = if count == 0 {
        vec![b"_missing".to_vec()]
    } else {
        (0..count.min(1024))
            .map(|i| {
                let index = (i * 137) % count;
                let mut name = names[index].clone();
                match fields[1] {
                    "hit" => {}
                    "miss" => name.push(b'x'),
                    "early" => name[0] = 0xff,
                    _ => panic!("unknown query"),
                }
                name
            })
            .collect()
    };
    let mut expected = 0u64;
    for (i, name) in queries.iter().enumerate() {
        let want = if count > 0 && fields[1] == "hit" {
            Some(if ((i * 137) % count).is_multiple_of(3) {
                4
            } else {
                0
            })
        } else {
            None
        };
        assert_eq!(flags(&trie, name).unwrap(), want);
        expected = expected.wrapping_add(want.unwrap_or(16));
    }
    let run = || {
        let mut checksum = 0u64;
        for query in &queries {
            checksum = checksum.wrapping_add(
                flags(black_box(&trie), black_box(query))
                    .unwrap()
                    .unwrap_or(16),
            );
        }
        checksum
    };
    assert_eq!(run(), expected);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"queries\":{},\"size\":{},\"checksum\":{expected}}}",
        start.elapsed().as_nanos(),
        queries.len(),
        trie.len()
    );
}

use bald_wasm_binary::binary::{blob, section, uint};
use bald_wasm_sections::Sections;
use std::{hint::black_box, time::Instant};
use wasmparser::{BinaryReader, Chunk, Parser, Payload};

fn bald(bytes: &[u8]) -> usize {
    Sections::new(bytes)
        .unwrap()
        .map(|s| {
            let s = s.unwrap();
            s.offset + s.data.len() + s.id as usize
        })
        .sum()
}
// Previous production archive path, including its optimized bulk body skip.
#[expect(clippy::wildcard_enum_match_arm)]
fn previous(mut bytes: &[u8]) -> usize {
    let mut parser = Parser::new(0);
    let mut sum = 0;
    loop {
        let Chunk::Parsed { payload, consumed } = parser.parse(bytes, true).unwrap() else {
            panic!()
        };
        bytes = &bytes[consumed..];
        if let Some((id, range)) = payload.as_section() {
            sum += id as usize + range.end as usize;
        }
        match payload {
            Payload::CodeSectionStart { count, size, .. } => {
                let mut reader = BinaryReader::new(&bytes[..size as usize], parser.offset());
                for _ in 0..count {
                    reader.read_reader().unwrap();
                }
                assert!(reader.eof());
                parser.skip_section();
                bytes = &bytes[size as usize..];
            }
            Payload::End(_) => return sum,
            _ => {}
        }
    }
}
fn fixture(count: u32, body_len: usize, data_len: usize) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(&mut bytes, 1, &[1, 0x60, 0, 0]);
    let mut funcs = Vec::new();
    uint(&mut funcs, count);
    funcs.resize(funcs.len() + count as usize, 0);
    section(&mut bytes, 3, &funcs);
    let mut code = Vec::new();
    uint(&mut code, count);
    for _ in 0..count {
        let mut body = vec![1; body_len];
        body[0] = 0;
        body[body_len - 1] = 0x0b;
        blob(&mut code, &body);
    }
    section(&mut bytes, 10, &code);
    let mut data = vec![1, 1];
    blob(&mut data, &vec![0; data_len]);
    section(&mut bytes, 11, &data);
    section(&mut bytes, 0, &[1, b'x']);
    bytes
}
fn main() {
    for (name, count, body, data, repetitions) in [
        ("small-object", 1, 16, 1, 100_000),
        ("many-functions", 4096, 32, 1, 500),
        ("large-bodies", 128, 4096, 1, 10_000),
        ("large-data", 1, 16, 4 * 1024 * 1024, 100_000),
    ] {
        let bytes = fixture(count, body, data);
        assert_eq!(bald(&bytes), previous(&bytes));
        let mut times = [Vec::new(), Vec::new()];
        for sample in 0..35 {
            for method in [sample % 2, 1 - sample % 2] {
                let f = [previous as fn(&[u8]) -> usize, bald][method];
                let start = Instant::now();
                for _ in 0..repetitions {
                    black_box(f(black_box(&bytes)));
                }
                if sample >= 4 {
                    times[method].push(start.elapsed().as_nanos() as f64 / repetitions as f64);
                }
            }
        }
        for v in &mut times {
            v.sort_by(f64::total_cmp);
        }
        println!("{name} samples_ns: {times:?}");
        println!(
            "{name}: previous_ns={:.1} bald_ns={:.1} speedup={:.2}x samples=31",
            times[0][15],
            times[1][15],
            times[0][15] / times[1][15]
        );
    }
}

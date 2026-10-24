use bald_script_parse_state::{Parser, State};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("skip-block-4096");
    let parts: Vec<_> = case.split('-').collect();
    let (op, shape, len) = (parts[0], parts[1], parts[2].parse::<usize>().unwrap());
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1000);
    let mut prefix = Vec::new();
    match shape {
        "none" => {}
        "space" => prefix.resize(len, b' '),
        "line" | "lineeof" => {
            prefix.push(b'#');
            prefix.resize(len + 1, b'x');
            if shape == "line" {
                prefix.push(b'\n');
            }
        }
        _ => {
            prefix.extend_from_slice(b"/*");
            for i in 0..len {
                prefix.push(match shape {
                    "stars" => b'*',
                    "slashes" => b'/',
                    "near" => b"*x/x"[i % 4],
                    _ => b'x',
                });
            }
            if shape != "unclosed" {
                prefix.extend_from_slice(b"*/");
            }
        }
    }
    let repeats = if op == "tokens" {
        if len >= 65536 { 8 } else { 64 }
    } else {
        1
    };
    let mut input = Vec::new();
    for _ in 0..repeats {
        input.extend_from_slice(&prefix);
        input.extend_from_slice(b"token ");
    }
    let mut elapsed = Duration::ZERO;
    let mut fingerprint = 0;
    for _ in 0..iterations {
        let mut state = State::default();
        let mut parser = Parser {
            src: black_box(&input),
            pos: 0,
            st: &mut state,
            load: None,
            include_eof: false,
            output_address: false,
        };
        let start = Instant::now();
        let mut words = Vec::new();
        if op == "skip" {
            parser.skip_ws();
        } else {
            while !parser.eof() {
                words.push(parser.word().unwrap());
            }
        }
        elapsed += start.elapsed();
        fingerprint = parser.pos as u64;
        for word in &words {
            for b in word.bytes().chain([0]) {
                fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(b));
            }
        }
        if let Some(error) = &state.lex_error {
            for b in error.to_string().bytes() {
                fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(b));
            }
        }
        black_box((words, state));
    }
    println!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        elapsed.as_nanos()
    );
}

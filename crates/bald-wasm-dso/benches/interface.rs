use bald_wasm_binary::binary;
use bald_wasm_types::types;
#[path = "../tests/support/mod.rs"]
mod support;
use std::{hint::black_box, path::Path, time::Instant};
fn main() {
    for (case, n) in [
        ("small-globals", 16),
        ("globals", 1000),
        ("extended-globals", 1000),
        ("tables", 1000),
        ("compact-imports", 1000),
        ("exports", 1000),
    ] {
        let mut payload = vec![];
        let mut exports = vec![];
        let id = match case {
            "compact-imports" | "exports" => {
                payload.extend([1, 1, b'm', 0, 0x7e, 0, 0]);
                binary::uint(&mut payload, n);
                for i in 0..n {
                    binary::name(&mut payload, &format!("f{i}"));
                }
                2
            }
            "tables" => {
                binary::uint(&mut payload, n);
                for _ in 0..n {
                    payload.extend([0x40, 0, 0x70, 0, 0, 0xd0, 0x70, 0x0b]);
                }
                4
            }
            _ => {
                binary::uint(&mut payload, n);
                for _ in 0..n {
                    payload.extend([0x7f, 0, 0x41, 0]);
                    if case == "extended-globals" {
                        for _ in 0..100 {
                            payload.extend([0x41, 1, 0x6a]);
                        }
                    }
                    payload.push(0x0b);
                }
                6
            }
        };
        let mut sections = vec![(1, &[1, 0x60, 0, 0][..]), (id, payload.as_slice())];
        if case == "exports" {
            binary::uint(&mut exports, n);
            for i in 0..n {
                binary::name(&mut exports, &format!("f{i}"));
                exports.push(0);
                binary::uint(&mut exports, i);
            }
            sections.push((7, &exports));
        }
        let bytes = support::module(&sections);
        support::compare(&bytes);
        let iterations = if n < 100 { 200 } else { 20 };
        let run = |new: bool| {
            let start = Instant::now();
            for _ in 0..iterations {
                if new {
                    black_box(
                        bald_wasm_dso::dso::Library::parse(
                            Path::new("bench.so"),
                            black_box(&bytes),
                        )
                        .unwrap(),
                    );
                } else {
                    black_box(
                        support::old::Library::parse(Path::new("bench.so"), black_box(&bytes))
                            .unwrap(),
                    );
                }
            }
            start.elapsed().as_nanos() / iterations
        };
        for _ in 0..4 {
            run(false);
            run(true);
        }
        let mut before = vec![];
        let mut after = vec![];
        for i in 0..31 {
            if i % 2 == 0 {
                before.push(run(false));
                after.push(run(true));
            } else {
                after.push(run(true));
                before.push(run(false));
            }
        }
        println!(
            "{{\"case\":\"{case}\",\"records\":{n},\"before_ns\":{before:?},\"after_ns\":{after:?}}}"
        );
    }
}

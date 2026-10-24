use bald_coff_directives::append;
use std::{borrow::Cow, hint::black_box, time::Instant};

fn input(shape: &str, length: usize, count: usize) -> Vec<u8> {
    let mut input = Vec::new();
    let name = vec![b'x'; length];
    for i in 0..count {
        let shape = if shape == "mixed" {
            ["plain", "quoted", "escaped", "doubled"][i % 4]
        } else {
            shape
        };
        match shape {
            "plain" => {
                input.extend_from_slice(b" /EXPORT:");
                input.extend_from_slice(&name);
            }
            "quoted" | "escaped" | "doubled" => {
                input.extend_from_slice(b" /EXPORT:\"");
                input.extend_from_slice(&name[..length / 2]);
                if shape == "escaped" {
                    input.extend_from_slice(b"\\\"");
                }
                if shape == "doubled" {
                    input.extend_from_slice(b"\"\"");
                }
                input.extend_from_slice(&name[length / 2..]);
                input.push(b'"');
            }
            "paths" | "dense" => {
                input.extend_from_slice(b" /DEFAULTLIB:\"");
                if shape == "paths" {
                    for _ in 0..length / 4 {
                        input.extend_from_slice(b"x\\y ");
                    }
                } else {
                    for _ in 0..length {
                        input.extend_from_slice(b"x\"\"");
                    }
                }
                input.push(b'"');
            }
            "bare" | "whole" => {
                input.extend_from_slice(b" \"");
                if shape == "whole" {
                    input.extend_from_slice(b"/EXPORT:");
                }
                input.extend_from_slice(&name);
                input.push(b'"');
            }
            _ => panic!("unknown shape"),
        }
    }
    input
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("quoted-256-4096");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(5);
    let fields: Vec<_> = case.split('-').collect();
    let length = fields[1].parse().unwrap();
    let count = fields[2].parse().unwrap();
    let input = input(fields[0], length, count);
    let run = || {
        let mut out = Vec::new();
        append(black_box(&input), &mut out);
        out
    };
    let out = run();
    let count = out.len();
    let mut fingerprint = 0u64;
    let mut owned = 0usize;
    for (name, value) in &out {
        for field in std::iter::once(name).chain(value.iter()) {
            owned += usize::from(matches!(field, Cow::Owned(_)));
            fingerprint = field.iter().fold(fingerprint, |hash, &byte| {
                hash.wrapping_mul(31).wrapping_add(u64::from(byte))
            });
            fingerprint = fingerprint
                .wrapping_mul(31)
                .wrapping_add(field.len() as u64);
        }
    }
    drop(out);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"count\":{count},\"size\":{},\"owned\":{owned},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        input.len()
    );
}

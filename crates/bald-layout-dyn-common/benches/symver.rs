//! Version-name splitting; corpus creation and scalar validation are untimed.
use bald_layout_dyn_common::split_symver;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("64-absent");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1000);
    let names: Vec<Vec<u8>> = if let Some(path) = case.strip_prefix("file:") {
        std::fs::read(path)
            .unwrap()
            .split(|&b| b == b'\n')
            .filter(|name| !name.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
    } else {
        let (length, shape) = case.split_once('-').unwrap();
        let length: usize = length.parse().unwrap();
        (0..4096)
            .map(|i| {
                let mut name: Vec<u8> = (0..length)
                    .map(|j| b'a' + ((i * 73 + j * 19) % 26) as u8)
                    .collect();
                if length != 0 && shape != "absent" {
                    let at = match shape {
                        "first" => 0,
                        "middle" => length / 2,
                        "last" => length - 1,
                        _ => panic!("unknown shape"),
                    };
                    name[at] = b'@';
                    if at + 1 < length && i % 2 == 0 {
                        name[at + 1] = b'@';
                    }
                }
                name
            })
            .collect()
    };
    let mut fingerprint = 0u64;
    for name in &names {
        let expected = match name.iter().position(|&b| b == b'@') {
            Some(at) => {
                let rest = &name[at + 1..];
                let default = rest.first() == Some(&b'@');
                (&name[..at], Some((&rest[usize::from(default)..], default)))
            }
            None => (name.as_slice(), None),
        };
        let actual = split_symver(name);
        assert_eq!(actual, expected);
        fingerprint = fingerprint
            .wrapping_mul(31)
            .wrapping_add(actual.0.len() as u64)
            .wrapping_add(
                actual
                    .1
                    .map_or(0, |(v, d)| (v.len() as u64) << 1 | u64::from(d)),
            );
    }
    let start = Instant::now();
    for _ in 0..iterations {
        for name in &names {
            black_box(split_symver(black_box(name)));
        }
    }
    println!(
        "{{\"ns\":{},\"names\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        names.len()
    );
}

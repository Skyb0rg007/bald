//! Alias collection and resolution, with input construction outside the timer.
use bald_macho_aliases::{collect, expand_names, resolve::resolve};
use bald_macho_core::Def;
use bald_macho_names::NameTable;
use bald_macho_types::{N_ABS, N_EXT, Nlist64};
use rustc_hash::{FxHashMap, FxHashSet};
use std::{hint::black_box, time::Instant};

fn hash(mut h: u64, name: &[u8], value: u64) -> u64 {
    for &b in name {
        h = h.wrapping_mul(31).wrapping_add(u64::from(b));
    }
    h.wrapping_mul(31).wrapping_add(value)
}

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("collect-2048-reverse");
    let parts: Vec<_> = case.split('-').collect();
    let operation = parts[0];
    let count: usize = parts[1].parse().unwrap();
    let shape = parts[2];
    assert!(matches!(operation, "collect" | "resolve" | "expand"));
    assert!(matches!(
        shape,
        "direct" | "forward" | "reverse" | "blocks" | "missing"
    ));
    let iterations: usize = args.get(2).map(|n| n.parse().unwrap()).unwrap_or(10);
    let mut aliases = Vec::new();
    let mut definitions = FxHashMap::default();
    let mut expected = FxHashMap::default();
    for i in 0..count {
        let group = match shape {
            "direct" | "missing" => i,
            "blocks" => i / 8,
            _ => 0,
        };
        let root = format!("root{group}");
        let value = group as u64 * 8 + 4096;
        if shape != "missing" {
            definitions.insert(
                root.clone().into_bytes(),
                Nlist64 {
                    n_strx: 37,
                    n_type: N_EXT | N_ABS,
                    n_sect: 0,
                    n_desc: 17,
                    n_value: value,
                },
            );
        }
        let first = matches!(shape, "direct" | "missing")
            || i == 0
            || (shape == "blocks" && i.is_multiple_of(8));
        let real = if first {
            root
        } else {
            format!("alias{}", i - 1)
        };
        let alias = format!("alias{i}");
        if shape != "missing" {
            expected.insert(alias.clone().into_bytes(), value);
        }
        aliases.push((real, alias));
    }
    if matches!(shape, "reverse" | "blocks") {
        aliases.reverse();
    }
    let (fingerprint, ns) = if operation == "collect" {
        let run = || {
            collect(
                black_box(&aliases),
                |name| definitions.get(name).copied(),
                |_| true,
                false,
            )
        };
        let output = run();
        assert_eq!(output.len(), expected.len());
        let mut seen = FxHashSet::default();
        let mut fingerprint = 0;
        for (name, symbol) in &output {
            assert!(seen.insert(*name));
            assert_eq!(
                (
                    symbol.n_strx,
                    symbol.n_type,
                    symbol.n_sect,
                    symbol.n_desc,
                    symbol.n_value
                ),
                (0, N_EXT | N_ABS, 0, 17, expected[*name])
            );
            fingerprint = hash(fingerprint, name, symbol.n_value);
        }
        drop(output);
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = black_box(run());
        }
        (fingerprint, start.elapsed().as_nanos())
    } else if operation == "expand" {
        let seed: FxHashSet<&[u8]> = definitions.keys().map(Vec::as_slice).collect();
        let run = || {
            let mut touched = seed.clone();
            expand_names(&mut touched, black_box(&aliases));
            touched
        };
        let output = run();
        assert_eq!(output.len(), seed.len() + expected.len());
        for name in seed
            .iter()
            .copied()
            .chain(expected.keys().map(Vec::as_slice))
        {
            assert!(output.contains(name));
        }
        let mut sorted: Vec<_> = output.iter().copied().collect();
        sorted.sort_unstable();
        let fingerprint = sorted.into_iter().fold(0, |h, name| hash(h, name, 0));
        drop(output);
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(run());
        }
        (fingerprint, start.elapsed().as_nanos())
    } else {
        let mut names = NameTable::default();
        let seed: FxHashMap<_, _> = definitions
            .iter()
            .map(|(name, symbol)| {
                (
                    names.intern_unchecked(name),
                    Def::Absolute {
                        value: symbol.n_value,
                    },
                )
            })
            .collect();
        let ids: Vec<_> = aliases
            .iter()
            .map(|(real, alias)| {
                names.intern_unchecked(real.as_bytes());
                names.intern_unchecked(alias.as_bytes())
            })
            .collect();
        let commons = FxHashMap::default();
        let imports = FxHashMap::default();
        // The surrounding linker normally already interns these names. Keep
        // the table warm while resetting mutable definitions on every call.
        let mut run = || {
            let mut globals = seed.clone();
            let result = resolve(
                black_box(&aliases),
                &commons,
                &mut globals,
                &mut names,
                &imports,
                false,
                |_| true,
            );
            (globals, result)
        };
        let (globals, result) = run();
        let mut fingerprint = 0;
        if shape == "missing" && count != 0 {
            let error = match result {
                Err(e) => e.to_string(),
                Ok(_) => panic!("missing alias resolved"),
            };
            let (real, alias) = &aliases[0];
            assert_eq!(
                error,
                format!("-alias {real} {alias}: no definition of {real} in this link")
            );
            fingerprint = hash(0, error.as_bytes(), 0);
        } else {
            let resolved = result.unwrap();
            assert!(resolved.commons.is_empty() && resolved.imports.is_empty());
            assert_eq!(globals.len(), seed.len() + aliases.len());
            for ((_, alias), id) in aliases.iter().zip(&ids) {
                let Def::Absolute { value } = globals[id] else {
                    panic!("wrong alias kind")
                };
                assert_eq!(value, expected[alias.as_bytes()]);
                fingerprint = hash(fingerprint, alias.as_bytes(), value);
            }
        }
        drop(globals);
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = black_box(run());
        }
        (fingerprint, start.elapsed().as_nanos())
    };
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"aliases\":{count},\"fingerprint\":{fingerprint}}}"
    );
}

//! Function-name collection; objects, maps and output storage are built untimed.
use bald_ragged_table::RaggedTable;
use bald_wasm_binary::binary::{name, section};
use bald_wasm_function_names::function_names::{collect, collect_serial};
use bald_wasm_object::object::Symbol;
use bald_wasm_parse::parse::parse;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("serial-4096-1-dense");
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[1].parse().unwrap();
    let per: usize = parts[2].parse().unwrap();
    let mode = parts[3];
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let demangle = mode != "off";
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    let mut linking = Vec::new();
    name(&mut linking, "linking");
    linking.push(2);
    section(&mut bytes, 0, &linking);
    let mut objects: Vec<_> = (0..count)
        .map(|i| parse(format!("{i}.o"), &bytes).unwrap())
        .collect();
    let mut ids = RaggedTable::filled(std::iter::repeat_n(per, count), None);
    let mut functions = Vec::new();
    let mut expected = Vec::new();
    for (oi, object) in objects.iter_mut().enumerate() {
        for ci in 0..per {
            let index = (oi * per + ci) as u32;
            ids[oi][ci] = Some(index);
            functions.push((oi, ci));
            object.symbols.push(Symbol {
                kind: 0,
                flags: 0,
                index: ci as u32,
                offset: 0,
                size: 0,
                alignment: 0,
                name: "fallback",
            });
            if mode != "none" && (mode != "sparse" || ci.is_multiple_of(16)) {
                object.debug_names.insert((1, ci as u32), "literal");
                if demangle {
                    expected.push(index);
                }
            }
        }
    }
    for object in &mut objects {
        object.debug_names.compact();
    }
    let mut names = vec![None; count * per];
    let run = |names: &mut [_]| {
        names.fill(None);
        if parts[0] == "parallel" {
            collect(names, 0, &objects, &ids, &functions, demangle, &pool)
        } else {
            collect_serial(names, &objects, &ids, &functions, demangle)
        }
    };
    let output = run(&mut names);
    assert_eq!(output, expected);
    for (index, actual) in names.iter().enumerate() {
        let ci = index % per;
        let debug = mode != "none" && (mode != "sparse" || ci.is_multiple_of(16));
        assert_eq!(
            actual.as_deref(),
            Some(if debug { "literal" } else { "fallback" })
        );
    }
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &i| h.wrapping_mul(31).wrapping_add(i.into()));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run(black_box(&mut names)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"functions\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        functions.len()
    );
}

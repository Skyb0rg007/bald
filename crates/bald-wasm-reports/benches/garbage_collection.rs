//! Complete GC reporting; stdout is redirected by the measurement driver.
use bald_wasm_object::object::{Chunk, Import, Object, Symbol};
use bald_wasm_options::Options;
use bald_wasm_reports::reports::garbage_collection;
use bald_wasm_values::reachable::Reachable;
use std::{collections::BTreeSet, hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args[1].parse().unwrap();
    let shape = args[2].as_str();
    let iterations: usize = args[3].parse().unwrap();
    let file_bytes = args.get(4).map(|path| std::fs::read(path).unwrap());
    let names: Vec<_> = (0..count * 3 + 5)
        .map(|i| format!("symbol_{i:08x}"))
        .collect();
    let import = Import {
        module: "env",
        name: "import",
        ty: 0,
    };
    let mut object = Object {
        name: "lib.a(member.o)".into(),
        imports: vec![import.clone(); 3],
        globals: vec![import.clone(); 2],
        tag_imports: vec![import; 1],
        code: vec![Chunk::new(&[0, 0x0b], 0); count],
        defined_globals: vec![Chunk::new(&[0x7f, 0, 0x41, 0, 0x0b], 0); count],
        tags: vec![0; count],
        data_names: vec!["data"; count / 16],
        ..Object::default()
    };
    for (kind, base) in [(0, 3), (2, 2), (4, 1)] {
        for i in 0..count {
            if shape == "anonymous" && i % 2 == 0 {
                continue;
            }
            let name = &names[i + kind as usize / 2 * count];
            let index = (i + base) as u32;
            let flags = if kind != 0 && i % 7 == 0 { 0x10 } else { 0 };
            object.symbols.push(Symbol {
                kind,
                flags,
                index,
                name,
                offset: 0,
                size: 0,
                alignment: 0,
            });
            // Aliases must retain the first name. Undefined globals/tags must be skipped.
            if i % 7 == 0 {
                object.symbols.push(Symbol {
                    kind,
                    flags: 0,
                    index,
                    name: "alias",
                    offset: 0,
                    size: 0,
                    alignment: 0,
                });
            }
        }
    }
    if shape == "reversed" {
        object.symbols.reverse();
    }
    if shape == "mixed" {
        let mut seed = 471u64;
        for i in (1..object.symbols.len()).rev() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            object.symbols.swap(i, seed as usize % (i + 1));
        }
    }
    if let Some(bytes) = &file_bytes {
        object =
            bald_wasm_parse::parse::parse_for_link(&Options::default(), "clang.o".into(), bytes)
                .unwrap();
    }
    let data_count = object.data_names.len();
    let fingerprint = object.symbols.iter().fold(0u64, |h, s| {
        s.name.bytes().fold(
            h.wrapping_add(u64::from(s.index) + u64::from(s.flags)),
            |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)),
        )
    });
    let objects = [object];
    let mut code = Reachable::new([count], false);
    let mut data = Reachable::new([data_count], false);
    let mut globals = BTreeSet::new();
    let mut tags = BTreeSet::new();
    for i in 0..count {
        let live = match shape {
            "live" => true,
            "one" => i != count / 2,
            "eight" => i >= 8,
            "nine" => i >= 9,
            "sparse" => i % 128 != 0,
            _ => false,
        };
        if live {
            code.insert((0, i));
            globals.insert((0, i));
            tags.insert((0, i));
        }
    }
    for i in 0..data_count {
        data.insert((0, i));
    }
    let opts = Options {
        gc: true,
        print_gc: shape != "disabled",
        ..Options::default()
    };
    let start = Instant::now();
    for _ in 0..iterations {
        garbage_collection(
            black_box(&opts),
            black_box(&objects),
            &[shape != "inactive"],
            &code,
            &data,
            &globals,
            &tags,
        );
    }
    eprintln!(
        "{{\"ns\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}

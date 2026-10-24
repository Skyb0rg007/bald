//! Complete producer/feature metadata append; fixture construction is untimed.
use bald_wasm_metadata::metadata::append;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use std::{collections::BTreeMap, hint::black_box, time::Instant};

fn fixture(count: usize, width: usize, shape: &str) -> (Vec<Object<'static>>, Vec<bool>) {
    let mut objects: Vec<_> = (0..count)
        .map(|i| {
            let producers = (0..if matches!(shape, "empty" | "features")
                || (shape == "sparse-first" && i != 0)
                || (shape == "sparse-last" && i + 1 != count)
            {
                0
            } else {
                width
            })
                .map(|j| {
                    let mut field = ["language", "processed-by", "sdk"][j % 3].to_owned();
                    let mut tool = ["C11", "clang", "wasi-sdk"][j % 3].to_owned();
                    let mut version = "22.1.8".to_owned();
                    match shape {
                        "unique" => tool = format!("tool_{i}_{j}"),
                        "fields" => field = format!("field_{i}_{j}"),
                        "conflict" | "reverse" => version = format!("version_{i}_{j}"),
                        "long" => {
                            let prefix = "Namespace".repeat(28);
                            field.insert_str(0, &prefix);
                            tool.insert_str(0, &prefix);
                            version.insert_str(0, &prefix);
                        }
                        "unicode" => {
                            field = format!("字段{}", j % 3);
                            tool = format!("编译器{}", j % 3);
                            version = format!("版本{i}");
                        }
                        _ => {}
                    }
                    (field, tool, version)
                })
                .collect();
            Object {
                producers,
                ..Object::default()
            }
        })
        .collect();
    if shape == "reverse" {
        objects.reverse();
        for o in &mut objects {
            o.producers.reverse();
        }
    }
    let mut active: Vec<_> = (0..count)
        .map(|i| shape != "inactive" && (shape != "partial" || i % 3 != 0))
        .collect();
    if shape == "short-active" {
        active.truncate(count / 2);
    }
    (objects, active)
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args.get(1).map(|a| a.parse().unwrap()).unwrap_or(4096);
    let width: usize = args.get(2).map(|a| a.parse().unwrap()).unwrap_or(3);
    let shape = args.get(3).map(String::as_str).unwrap_or("shared");
    let iterations: usize = args.get(4).map(|a| a.parse().unwrap()).unwrap_or(20);
    let (objects, active) = fixture(count, width, shape);
    let mut opts = Options {
        strip_all: matches!(shape, "strip" | "keep"),
        ..Options::default()
    };
    if shape == "keep" {
        opts.keep_sections.insert("producers".into());
    }
    let features: BTreeMap<_, _> = if shape == "empty" {
        BTreeMap::new()
    } else {
        [("mutable-globals".into(), b'+'), ("sign-ext".into(), b'+')].into()
    };
    let mut check = b"\0asm\x01\0\0\0".to_vec();
    append(&mut check, &objects, &active, features.clone(), &opts);
    if let Some(path) = args.get(5) {
        std::fs::write(path, &check).unwrap();
    }
    let fingerprint = check
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let mut ns = 0;
    for _ in 0..iterations {
        let owned_features = features.clone();
        let start = Instant::now();
        let mut output = b"\0asm\x01\0\0\0".to_vec();
        append(
            black_box(&mut output),
            black_box(&objects),
            black_box(&active),
            owned_features,
            black_box(&opts),
        );
        black_box(output);
        ns += start.elapsed().as_nanos();
    }
    println!(
        "{{\"ns\":{ns},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
        check.len()
    );
}

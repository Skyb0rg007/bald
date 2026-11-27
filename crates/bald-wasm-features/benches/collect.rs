//! Complete feature-policy collection; input construction is untimed.
use bald_wasm_features::features::collect;
use bald_wasm_object::object::{FeaturePolicy, Object};
use bald_wasm_options::{Options, OutputKind, Threading};
use std::{collections::BTreeSet, hint::black_box, time::Instant};

fn fixture(count: usize, width: usize, shape: &str) -> (Vec<Object<'static>>, Vec<bool>, Options) {
    let labels = ["atomics", "bulk-memory", "mutable-globals", "sign-ext"];
    let mut objects: Vec<_> = (0..count)
        .map(|i| {
            let features = (0..if shape == "empty"
                || (shape == "sparse-first" && i != 0)
                || (shape == "sparse-last" && i + 1 != count)
            {
                0
            } else {
                width
            })
                .map(|j| {
                    let mut name = labels[j % labels.len()].to_owned();
                    match shape {
                        "unique" => name = format!("feature_{i}_{j}"),
                        "long" => name.insert_str(0, &"Namespace".repeat(28)),
                        "unicode" => name = format!("功能{}", j % 4),
                        _ => {}
                    }
                    let prefix = match shape {
                        "disallowed" => FeaturePolicy::Disallowed,
                        "conflict" if i + 1 == count => FeaturePolicy::Disallowed,
                        "shared-denied" => {
                            name = "shared-mem".into();
                            FeaturePolicy::Disallowed
                        }
                        _ => FeaturePolicy::Used,
                    };
                    (prefix, name)
                })
                .collect();
            Object { features, ..Object::default() }
        })
        .collect();
    if shape == "reverse" {
        objects.reverse();
        for o in &mut objects {
            o.features.reverse();
        }
    }
    let active = (0..count).map(|i| shape != "inactive" && (shape != "partial" || i % 3 != 0)).collect();
    let mut opts = Options::default();
    match shape {
        "explicit" | "extra" | "denied" | "no-check" => {
            opts.features = Some(if matches!(shape, "explicit" | "extra") {
                labels.into_iter().map(str::to_owned).collect()
            } else {
                BTreeSet::new()
            });
        }
        "shared" | "shared-denied" => opts.threading = Threading::SharedMemory,
        "shared-missing" => {
            opts.threading = Threading::SharedMemory;
            opts.features = Some(BTreeSet::new());
        }
        "pic" => opts.output_kind = OutputKind::Shared,
        _ => {}
    }
    if shape == "extra" {
        opts.extra_features.insert("extra-feature".into());
    }
    if shape == "no-check" {
        opts.check_features = false;
    }
    (objects, active, opts)
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args.get(1).map(|a| a.parse().unwrap()).unwrap_or(4096);
    let width: usize = args.get(2).map(|a| a.parse().unwrap()).unwrap_or(4);
    let shape = args.get(3).map(String::as_str).unwrap_or("shared-names");
    let iterations: usize = args.get(4).map(|a| a.parse().unwrap()).unwrap_or(20);
    let (objects, active, opts) = fixture(count, width, shape);
    let check = match collect(&opts, &objects, &active) {
        Ok(features) => {
            let mut bytes = b"OK\n".to_vec();
            for name in features {
                bytes.push(b'+');
                bytes.extend_from_slice(name.as_bytes());
                bytes.push(b'\n');
            }
            bytes
        }
        Err(error) => format!("ERROR\n{error}\n").into_bytes(),
    };
    if let Some(path) = args.get(5) {
        std::fs::write(path, &check).unwrap();
    }
    let fingerprint = check.iter().fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let mut ns = 0;
    for _ in 0..iterations {
        let start = Instant::now();
        let _ = black_box(collect(black_box(&opts), black_box(&objects), black_box(&active)));
        ns += start.elapsed().as_nanos();
    }
    println!("{{\"ns\":{ns},\"bytes\":{},\"fingerprint\":{fingerprint}}}", check.len());
}

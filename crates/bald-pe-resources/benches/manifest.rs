//! Complete default-manifest generation or in-process manifest-to-COFF conversion.
use bald_args_pe::PeArgs;
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRecorder;
use bald_pe_resources::resources::{build, default_manifest};
use std::{hint::black_box, time::Instant};

fn directives(text: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 60];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[20..28].copy_from_slice(b".drectve");
    bytes[36..40].copy_from_slice(&(text.len() as u32).to_le_bytes());
    bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&0x00100a00u32.to_le_bytes());
    bytes.extend_from_slice(text);
    bytes
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count: usize = parts[0].parse().unwrap();
    let distinct: usize = parts[1].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let deps: Vec<_> = (0..count)
        .map(|i| {
            format!(
                "name='{}component{:08}' version='1.0.0.0'",
                if parts[2] == "long" {
                    "Namespace".repeat(28)
                } else {
                    String::new()
                },
                if parts[2] == "tail" && i >= distinct {
                    0
                } else {
                    i % distinct
                },
            )
        })
        .collect();
    let mut opts = PeArgs {
        manifest_embed: true,
        timestamp: 77,
        ..Default::default()
    };
    if parts[2] == "nouac" {
        opts.manifest_uac = false;
    } else if parts[2] == "admin" {
        opts.manifest_level = "\"requireAdministrator\"".into();
        opts.manifest_ui_access = "\"true\"".into();
    }
    let mut bytes = Vec::new();
    if parts[3] == "directives" {
        let text: String = deps
            .iter()
            .map(|dep| format!(r#" /manifestdependency:"{dep}""#))
            .collect();
        bytes = directives(text.as_bytes());
    } else {
        opts.manifest_dependencies = deps;
    }
    let mut objects = if bytes.is_empty() {
        Vec::new()
    } else {
        vec![CoffObject::parse("directives.obj", &bytes).unwrap()]
    };
    let mut run = || {
        if parts[4] == "embed" {
            let mut warnings = Vec::new();
            let output = build(
                &[],
                black_box(&mut objects),
                black_box(&opts),
                0x8664,
                (false, false),
                CacheRecorder::default(),
                &mut warnings,
            )
            .unwrap()
            .unwrap();
            assert!(warnings.is_empty());
            output
        } else {
            default_manifest(black_box(&objects), black_box(&opts))
                .unwrap()
                .into_bytes()
        }
    };
    let check = run();
    if let Some(path) = args.get(3) {
        std::fs::write(path, &check).unwrap();
    }
    let fingerprint = check
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        r#"{{"ns":{},"bytes":{},"fingerprint":{fingerprint}}}"#,
        start.elapsed().as_nanos(),
        check.len()
    );
}

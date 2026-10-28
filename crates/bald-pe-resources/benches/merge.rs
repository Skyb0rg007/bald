//! Complete public resource merging; object parsing and result validation are untimed.
use bald_args_pe::PeArgs;
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRecorder;
use bald_pe_resources::resources::build;
use std::{hint::black_box, path::PathBuf, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("4096-ordered");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let root = PathBuf::from(
        std::env::var("BALD_RESOURCE_OBJECTS").expect("set resource objects directory"),
    );
    let bytes = if matches!(case, "empty" | "manifest") {
        Vec::new()
    } else {
        std::fs::read(root.join(format!(
            "{}.obj",
            if case == "pass-through" {
                "16384-ordered"
            } else {
                case
            }
        )))
        .unwrap()
    };
    let parse = || {
        if bytes.is_empty() {
            Vec::new()
        } else {
            vec![CoffObject::parse("input.obj", &bytes).unwrap()]
        }
    };
    let opts = PeArgs {
        manifest_embed: !matches!(case, "empty" | "pass-through"),
        force_multiple_res: true,
        timestamp: 77,
        ..Default::default()
    };
    let emit = |objects: &mut [CoffObject<'_>]| {
        let mut warnings = Vec::new();
        let output = build(
            &[],
            objects,
            &opts,
            0x8664,
            (false, false),
            CacheRecorder::default(),
            &mut warnings,
        )
        .unwrap();
        (output, warnings)
    };
    let (output, warnings) = emit(&mut parse());
    assert_eq!(output.is_none(), matches!(case, "empty" | "pass-through"));
    if let Some(capture) = std::env::var_os("BALD_RESOURCE_CAPTURE") {
        let path = PathBuf::from(capture);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(
            path.join(format!("{case}.obj")),
            output.as_deref().unwrap_or_default(),
        )
        .unwrap();
        std::fs::write(path.join(format!("{case}.warnings")), warnings.join("\n")).unwrap();
    }
    let fingerprint = output
        .as_deref()
        .unwrap_or_default()
        .iter()
        .copied()
        .chain(warnings.iter().flat_map(|s| s.bytes()))
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let mut inputs: Vec<_> = (0..iterations).map(|_| parse()).collect();
    let start = Instant::now();
    for objects in &mut inputs {
        drop(black_box(emit(black_box(objects))));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"output_bytes\":{},\"warnings\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        output.as_ref().map_or(0, Vec::len),
        warnings.len()
    );
}

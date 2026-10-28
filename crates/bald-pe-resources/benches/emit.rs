//! Complete public resource conversion, including output/warning destruction.
use bald_args_pe::PeArgs;
use bald_input_cache_state::CacheRecorder;
use bald_pe_resources::resources::build;
use std::{hint::black_box, path::PathBuf, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn field(out: &mut Vec<u8>, text: Option<&str>, id: u16) {
    if let Some(text) = text {
        for ch in text.encode_utf16().chain([0]) {
            out.extend_from_slice(&ch.to_le_bytes());
        }
    } else {
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
}
fn resource(i: usize, shape: &str) -> Vec<u8> {
    let mut bytes = vec![0; 8];
    let named =
        (shape == "unicode").then(|| format!("λ_日本語_resource_{i:08x}_long_shared_prefix"));
    field(
        &mut bytes,
        (shape == "unicode").then_some("Type_资源"),
        if shape == "languages" {
            10
        } else {
            (i % 24 + 1) as u16
        },
    );
    field(
        &mut bytes,
        named.as_deref(),
        if shape == "languages" {
            (i / 16 + 1) as u16
        } else {
            (i / 24 + 1) as u16
        },
    );
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes.extend_from_slice(&[0; 4]);
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(
        &(if shape == "languages" {
            0x400 + (i % 16) as u16
        } else {
            0x409
        })
        .to_le_bytes(),
    );
    bytes.extend_from_slice(&[0; 8]);
    let header = bytes.len() as u32;
    bytes[..4].copy_from_slice(&32u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&header.to_le_bytes());
    for _ in 0..4 {
        bytes.extend_from_slice(&(i as u64).wrapping_mul(7919).to_le_bytes());
    }
    bytes
}
fn inputs(root: &std::path::Path, count: usize, shape: &str, case: &str) -> Vec<PathBuf> {
    let sources = match shape {
        "sources" => 4,
        "duplicates" => 2,
        _ => 1,
    };
    (0..sources)
        .map(|source| {
            let mut bytes = vec![0; 32];
            bytes[4] = 32;
            bytes[8..10].copy_from_slice(&0xffffu16.to_le_bytes());
            bytes[12..14].copy_from_slice(&0xffffu16.to_le_bytes());
            for i in 0..count {
                if shape != "sources" || i % sources == source {
                    bytes.extend(resource(i, shape));
                }
            }
            let path = root.join(format!("{case}-{source}.res"));
            std::fs::write(&path, bytes).unwrap();
            path
        })
        .collect()
}
fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("2048-id");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let root =
        PathBuf::from(std::env::var("BALD_RESOURCE_FIXTURES").expect("set fixture directory"));
    std::fs::create_dir_all(&root).unwrap();
    let files = if let Some(index) = case.strip_prefix("native-") {
        let root = std::env::var("BALD_RESOURCE_REPLAYS").expect("set replay directory");
        vec![PathBuf::from(root).join(format!("{index}.res"))]
    } else if let Some((count, shape)) = case.split_once('-') {
        inputs(&root, count.parse().unwrap(), shape, case)
    } else {
        Vec::new()
    };
    let opts = PeArgs {
        manifest_embed: case == "manifest",
        force_multiple_res: true,
        timestamp: 77,
        ..Default::default()
    };
    let emit = || {
        let mut warnings = Vec::new();
        let output = build(
            &files,
            &mut [],
            &opts,
            0x8664,
            (false, false),
            CacheRecorder::default(),
            &mut warnings,
        )
        .unwrap();
        (output, warnings)
    };
    let (output, warnings) = emit();
    assert_eq!(output.is_none(), case == "empty");
    let bytes = output.as_deref().unwrap_or_default();
    if let Some(root) = std::env::var_os("BALD_RESOURCE_CAPTURE") {
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(PathBuf::from(&root).join(format!("{case}.obj")), bytes).unwrap();
        std::fs::write(
            PathBuf::from(&root).join(format!("{case}.warnings")),
            warnings.join("\n"),
        )
        .unwrap();
    }
    let fingerprint = bytes
        .iter()
        .copied()
        .chain(warnings.iter().flat_map(|s| s.bytes()))
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let start = Instant::now();
    for _ in 0..iterations {
        drop(black_box(emit()));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"output_bytes\":{},\"warnings\":{},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos(),
        bytes.len(),
        warnings.len()
    );
}

use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR64, Reloc, SymbolId};
use bald_pe_incr_refs::{CodeReferences, InteriorTargets, RelocationOptions};
use bald_test_support_pe::coff_proof::{ProofMode, bytes, roles};
use std::{hint::black_box, time::Instant};
#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;
fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let fields: Vec<_> = case.split('-').collect();
    let depth: usize = fields[0].parse().unwrap();
    let count: usize = fields[1].parse().unwrap();
    let mode = fields[2];
    let iterations: usize = args[2].parse().unwrap();
    // The object's shape; the bench's own relocation modes use the code shape.
    let shape = match mode {
        "unshared" => ProofMode::Unshared,
        "nodup" => ProofMode::NoDup,
        "plain" => ProofMode::Plain,
        "unwind" => ProofMode::Unwind,
        "cycle" => ProofMode::Cycle,
        _ => ProofMode::Code,
    };
    let bytes = bytes(depth, shape, IMAGE_FILE_MACHINE_AMD64);
    let object = CoffObject::parse("proof.obj", &bytes).unwrap();
    let roles = roles(depth, shape);
    let run = || {
        let targets = InteriorTargets::new(1);
        let options = RelocationOptions {
            machine: IMAGE_FILE_MACHINE_AMD64,
            mingw: false,
            gnu: false,
            fixed: false,
            image_base: 0,
            data_crcs: None,
            interiors: Some(&targets),
        };
        let mut proof = options.proof(black_box(&object), 0, 0, black_box(&roles)).unwrap();
        for i in 0..count {
            let relocation = Reloc {
                virtual_address: 0,
                symbol: SymbolId::from_u32(u32::from(mode == "external")),
                rtype: IMAGE_REL_AMD64_ADDR64,
            };
            let target = 0x4000 + if mode == "duplicate" { 0 } else { i as u64 * 16 };
            proof.record(black_box(relocation), black_box(0), black_box(target), black_box(mode != "data"));
        }
        targets.into_targets()
    };
    let mut expected = CodeReferences::default();
    let values: Vec<_> =
        (0..if mode == "duplicate" { count.min(1) } else { count }).map(|i| 0x4000 + i as u64 * 16).collect();
    if mode == "external" {
        expected.entry = values;
    } else if mode == "data" && count != 0 {
        expected.data_objects = vec![0];
    } else if matches!(mode, "code" | "duplicate") {
        expected.retained = values;
    }
    assert_eq!(run(), expected);
    let encoded = expected.encode();
    let fingerprint = twox_hash::XxHash3_128::oneshot(&encoded);
    let begin = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(run(), expected);
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"fingerprint\":{fingerprint},\"length\":{}}}",
        encoded.len()
    );
}

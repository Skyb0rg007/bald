//! Audit 34 (PEARM64): lld-link's default /MERGE rules.
use bald_coff::CoffObject;
use bald_pe_section_plan::{DefaultMerges, Discovered};

/// An ARM64 object with one `.drectve` section holding `directives`.
fn directive_object(directives: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 20 + 40];
    bytes[..2].copy_from_slice(&0xaa64u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[20..28].copy_from_slice(b".drectve");
    bytes[36..40].copy_from_slice(&(directives.len() as u32).to_le_bytes());
    bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&0x100a00u32.to_le_bytes());
    bytes.extend_from_slice(directives);
    bytes
}

fn warnings(directives: &[u8], defaults: DefaultMerges) -> Vec<String> {
    let bytes = directive_object(directives);
    let objects = [CoffObject::parse("<command line>", &bytes).unwrap()];
    let discovered = Discovered {
        outsecs: Vec::new(),
        out_index: Default::default(),
        placements: vec![Vec::new()],
        contributions: Vec::new(),
    };
    let plan = bald_pe_section_placement::place(
        &objects,
        discovered,
        vec![Vec::new()],
        Default::default(),
        false,
        defaults,
        None,
    )
    .unwrap();
    plan.warnings
}

/// Severity: wrong-output (missing diagnostic).
/// Reference: lld-link 23 adds every default merge rule (`.idata`,
/// `.didat`, `.edata`, `.xdata`, `.00cfg` into `.rdata`, `.bss` into
/// `.data`, and for MinGW `.ctors`/`.dtors`/`.CRT` into `.rdata`) with
/// `parseMerge` after the user's /MERGE options, which warns
/// "<from>=<to>: already merged into <user target>" for each conflict.
/// Repro: `lld-link e.obj g.obj /merge:.xdata=.pdata` (ARM64 objects with
/// unwind data): LLD 23 warns ".xdata=.rdata: already merged into .pdata";
/// bald warned only for `.bss`.
/// Offender: crates/bald-pe-section-placement/src/merge.rs `apply`
/// (default rules inserted with a silent `or_insert`).
#[test]
fn a34_pearm64_02_conflicting_default_merges_warn() {
    assert_eq!(
        warnings(b" /merge:.xdata=.pdata /merge:.idata=.text /merge:.bss=.zz", DefaultMerges::Msvc),
        [
            ".idata=.rdata: already merged into .text",
            ".xdata=.rdata: already merged into .pdata",
            ".bss=.data: already merged into .zz"
        ]
    );
    assert_eq!(
        warnings(b" /merge:.CRT=.data /merge:.00cfg=.rdata", DefaultMerges::MinGw),
        [".CRT=.rdata: already merged into .data"]
    );
}

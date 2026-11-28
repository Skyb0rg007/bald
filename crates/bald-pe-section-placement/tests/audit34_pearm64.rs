use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_pe_section_plan::{DefaultMerges, Discovered};

/// An ARM64 object with one `.drectve` section holding `directives`.
fn directive_object(directives: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 20 + 40];
    Le::put_at::<u16>(&mut bytes, 0, 0xaa64u16);
    Le::put_at(&mut bytes, 2, 1u16);
    bytes[20..28].copy_from_slice(b".drectve");
    Le::put_at(&mut bytes, 36, directives.len() as u32);
    Le::put_at(&mut bytes, 40, 60u32);
    Le::put_at::<u32>(&mut bytes, 56, 0x100a00u32);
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
    plan.warnings.iter().map(ToString::to_string).collect()
}

/// lld-link adds its default merge rules with `parseMerge` after the user's
/// /MERGE options, warning "<from>=<to>: already merged into <target>" for
/// each conflict.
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

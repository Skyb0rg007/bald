//! Sequences of two and three `-dylib` / `-bundle` options: bald as
//! ld64.lld links (or refuses) each with ld64.lld's Mach-O file type.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;

#[test]
fn bundle_and_dylib_sequences_match_ld64_lld() {
    if !bald_test_support_host_tools::have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let obj = t.obj_for("m", "x86_64-apple-macos", &[], ".text\n.globl _start\n_start: ret\n");
    let options = ["-dylib", "-bundle"];
    let sequences = (0..4).map(|bits| vec![options[bits & 1], options[bits >> 1]]);
    let triples = (0..8).map(|bits| vec![options[bits & 1], options[bits >> 1 & 1], options[bits >> 2]]);
    for flags in sequences.chain(triples) {
        let kinds: Vec<Option<u32>> = t
            .lld_pair(Flavor::Ld64Lld)
            .iter()
            .map(|linker| {
                let args =
                    [&["-arch", "x86_64", "-platform_version", "macos", "11", "11"], &flags[..], &[&obj]].concat();
                let linked = t.link_to(linker, "m.out", &args, false).status.success();
                linked.then(|| u32::from_le_bytes(std::fs::read(t.path("m.out")).unwrap()[12..16].try_into().unwrap()))
            })
            .collect();
        assert_eq!(kinds[0], kinds[1], "{flags:?}");
    }
}

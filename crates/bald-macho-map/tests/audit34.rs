//! Audit 34 (round 2): ld64.lld-style `-map` attribution.

use bald_macho_core::{Arch, MachoPlacements, OutSec};
use bald_macho_ids::OutputSectionId;
use bald_macho_link_synthetics::common::Symbol;
use bald_macho_map::{MapInputs, render_map};
use bald_macho_names::NameTable;
use std::path::Path;
use std::process::Command;

/// Severity: wrong-output (ld64.lld `-map` attribution). Status: fixed.
/// Reference: LLD 23 attributes a common symbol's `__common` space to the
/// object whose tentative definition was chosen (`[  1] _cv`, file 1 being
/// `mc.o`), not to `[  0] linker synthesized`.
/// Repro: `ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -dylib
/// -o mc.dylib mc.o -map mc.map` with `.comm _cv, 4, 2` (end to end:
/// crates/bald/tests/elf_options_output/textual_reports.rs::macho_map_attributes_commons_to_their_object).
/// Offending function: `bald_macho_map::render_map`, which used file index 0
/// for every `common_syms` entry.
#[test]
fn commons_are_attributed_to_their_object() {
    if !Command::new("clang").arg("--version").output().is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: no clang");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("mc.s"), ".globl _f\n_f: ret\n.comm _cv, 4, 2\n").unwrap();
    let status = Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-c", "mc.s", "-o", "mc.o"])
        .current_dir(temp.path())
        .status()
        .unwrap();
    assert!(status.success());
    let bytes = std::fs::read(temp.path().join("mc.o")).unwrap();
    let object = bald_macho_input::parse_bytes("mc.o".into(), &bytes).unwrap();
    let objects = [object];
    let mut names = NameTable::with_capacity(4);
    let name = names.intern_unchecked(b"_cv");
    let out_secs = [OutSec {
        segname: "__DATA".into(),
        sectname: "__common".into(),
        flags: 1,
        align_pow2: 2,
        size: 4,
        addr: 0x4000,
        offset: 0,
        zerofill: true,
        reserved1: 0,
        reserved2: 0,
        parts: Vec::new(),
    }];
    let placements = MachoPlacements::new(objects.iter().map(|object| object.sections.len()));
    let common = [Symbol { object: 0, name, address: 0x4000, section: 1, private: false }];
    let map = render_map(&MapInputs {
        output: Path::new("mc.dylib"),
        arch: Arch::Arm64,
        objects: &objects,
        dylibs: &[],
        out_secs: &out_secs,
        sec_order: &[OutputSectionId::from_usize_unchecked(0)],
        placements: &placements,
        names: &names,
        dead_strip: false,
        stub_names: &[],
        got_names: &[],
        local_got_names: &[],
        tlvp_names: &[],
        common_syms: &common,
    });
    let row = map.lines().find(|line| line.ends_with(" _cv")).unwrap_or_else(|| panic!("_cv missing:\n{map}"));
    assert!(row.contains("[  1] _cv"), "{row:?}\n{map}");
}

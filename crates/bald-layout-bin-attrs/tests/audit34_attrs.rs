//! Round-34 audit of `.riscv.attributes` merging against GNU ld 2.42
//! (`riscv64-linux-gnu-ld`) and ld.lld 23.
//!
//! Each test assembles small objects with `llvm-mc` (only `.attribute`
//! directives), parses them as the linker does and merges their
//! attributes with `merge_riscv_attributes`.

use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_attrs::merge_riscv_attributes;
use std::process::Command;

fn have_llvm_mc() -> bool {
    Command::new("llvm-mc").arg("--version").output().is_ok_and(|o| o.status.success())
}

fn assemble(dir: &std::path::Path, index: usize, attrs: &[&str]) -> Vec<u8> {
    let mut source = String::new();
    for attr in attrs {
        source.push_str(&format!(".attribute {attr}\n"));
    }
    source.push_str(&format!(".text\n.globl f{index}\nf{index}: nop\n"));
    let src = dir.join(format!("o{index}.s"));
    let obj = dir.join(format!("o{index}.o"));
    std::fs::write(&src, source).unwrap();
    let out =
        Command::new("llvm-mc").args(["-triple=riscv64", "-filetype=obj", "-o"]).arg(&obj).arg(&src).output().unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::read(obj).unwrap()
}

/// The merged section bytes of one object per attribute list, in order.
fn merge(inputs: &[&[&str]], lld: bool) -> anyhow::Result<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let data: Vec<Vec<u8>> = inputs.iter().enumerate().map(|(i, attrs)| assemble(dir.path(), i, attrs)).collect();
    let storage = LinkStorage::new();
    let names: Vec<String> = (0..data.len()).map(|i| format!("o{i}.o")).collect();
    let files: Vec<FileRef<'_>> =
        data.iter().zip(&names).map(|(bytes, name)| &*parse_object(&storage, name, bytes).unwrap()).collect();
    let sections: Vec<InputSectionId> = files
        .iter()
        .enumerate()
        .map(|(file, object)| {
            let index = object
                .sections
                .iter()
                .position(|s| object.section_name(s) == b".riscv.attributes")
                .expect(".riscv.attributes");
            InputSectionId::from_usize_unchecked(file, index)
        })
        .collect();
    merge_riscv_attributes(&files, &sections, lld, (|_: &str, _: &anyhow::Error| {}, |_: &str| {}))
}

/// The attribute payload after the `riscv` vendor and Tag_File headers.
fn payload(section: &[u8]) -> &[u8] {
    // 'A', length word, "riscv\0", Tag_File (1), length word.
    &section[1 + 4 + 6 + 1 + 4..]
}

/// Severity: wrong-output (valid link refused).
/// GNU ld (riscv_merge_arch_attr_info) checks each input's arch string for
/// conflicts but never the merged one, and `h` is the hypervisor extension,
/// unrelated to Zhinx: ld.lld 23 also links `rv64i2p1_h1p0` with
/// `rv64i2p1_zhinx1p0` (writing "rv64i2p1_h1p0_zicsr2p0_zfinx1p0_zhinx1p0_zhinxmin1p0"),
/// and GNU ld links `rv64i2p1_f2p2_d2p2` with `rv64i2p1_zfinx1p0`.
/// Repro: `.attribute arch, "rv64i2p1_h1p0"` in o0.o and
/// `.attribute arch, "rv64i2p1_zhinx1p0"` in o1.o; `riscv64-linux-gnu-ld` and
/// `ld.lld` link; bald (both personalities): "conflicting RISC-V extensions h
/// and zhinx". f + zfinx: GNU links, bald GNU mode refuses.
/// Offending code: bald-layout-bin-attrs/src/lib.rs `merge_arch_strings`
/// (the `zfinx`/`zdinx`/`zqinx`/`zhinx` conflict loop).
#[test]
fn a34_attrs_11_merged_arch_strings_are_not_conflict_checked_like_lld() {
    if !have_llvm_mc() {
        return;
    }
    for lld in [false, true] {
        merge(&[&[r#"arch, "rv64i2p1_h1p0""#], &[r#"arch, "rv64i2p1_zhinx1p0""#]], lld).unwrap();
    }
    merge(&[&[r#"arch, "rv64i2p1_f2p2_d2p2""#], &[r#"arch, "rv64i2p1_zfinx1p0""#]], false).unwrap();
    // ld.lld does refuse F with Zfinx.
    assert!(merge(&[&[r#"arch, "rv64i2p1_f2p2_d2p2""#], &[r#"arch, "rv64i2p1_zfinx1p0""#]], true).is_err());
}

/// Severity: wrong-output (section bytes differ from ld.lld).
/// ld.lld 23 (`RISCVAttributesSection::writeTo`) writes every integer
/// attribute first, in its `DenseMap` order (atomic_abi 14 before stack_align
/// 4 before unaligned_access 6 before the privileged-spec tags), then the
/// string ones (Tag_RISCV_arch).
/// Repro: one object with `arch "rv64i2p1_a2p1"`, `unaligned_access 1`,
/// `atomic_abi 1`, `stack_align 16`; `ld.lld -e 0 o.o; readelf -A` lists
/// Tag 14, stack_align, unaligned_access, arch; bald as ld.lld writes them in
/// tag order (stack_align, arch, unaligned_access, 14).
/// Offending code: bald-layout-bin-attrs/src/lib.rs `encode_riscv_attributes`
/// (BTreeMap order for both personalities).
#[test]
fn a34_attrs_12_lld_writes_integer_riscv_attributes_first() {
    if !have_llvm_mc() {
        return;
    }
    let attrs = [r#"arch, "rv64i2p1_a2p1""#, "unaligned_access, 1", "14, 1", "stack_align, 16"];
    let merged = merge(&[&attrs], true).unwrap();
    let mut want = vec![14, 1, 4, 16, 6, 1, 5];
    want.extend_from_slice(b"rv64i2p1_a2p1_zaamo1p0_zalrsc1p0\0");
    assert_eq!(payload(&merged), &want[..]);
}

/// Severity: wrong-output.
/// LLVM's attribute parser (used by ld.lld 23) stops at any tag below 32 it
/// does not know ("invalid tag 0x14 at offset 0x1a"), and the attributes
/// after it are lost: only the ones read before it are merged. bald's
/// ld.lld personality does this only for tag 16 (x3_reg_usage).
/// Repro: `llvm-mc -triple=riscv64` of `.attribute arch, "rv64i2p1"`,
/// `.attribute 20, 1`, `.attribute unaligned_access, 1`; `ld.lld -e 0 u.o`
/// warns and writes only Tag_RISCV_arch; bald as ld.lld also writes
/// Tag_RISCV_unaligned_access.
/// Offending code: bald-layout-bin-attrs/src/lib.rs `parse_riscv_attributes`
/// (`lld && tag == 16`).
#[test]
fn a34_attrs_13_lld_stops_at_any_unknown_low_riscv_tag() {
    if !have_llvm_mc() {
        return;
    }
    let merged = merge(&[&[r#"arch, "rv64i2p1""#, "20, 1", "unaligned_access, 1"]], true).unwrap();
    let mut want = vec![5];
    want.extend_from_slice(b"rv64i2p1\0");
    assert_eq!(payload(&merged), &want[..]);
}

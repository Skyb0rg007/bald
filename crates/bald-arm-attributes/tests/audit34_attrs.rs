//! Round-34 audit of `.ARM.attributes` merging (GNU personality) against
//! GNU ld 2.42 (`arm-linux-gnueabihf-ld`, elf32-arm.c
//! `elf32_arm_merge_eabi_attributes`).
//!
//! Each test assembles small objects with `llvm-mc` (only `.eabi_attribute`
//! directives), parses them as the linker does and merges their
//! attributes with `merge_attributes_for`.

use bald_arm_attributes::merge_attributes_for;
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_attrs::object_attributes::{self, Attributes, int};
use std::collections::BTreeMap;
use std::process::Command;

fn have_llvm_mc() -> bool {
    Command::new("llvm-mc").arg("--version").output().is_ok_and(|o| o.status.success())
}

fn assemble(dir: &std::path::Path, index: usize, attrs: &[(u64, u64)]) -> Vec<u8> {
    let mut source = String::new();
    for (tag, value) in attrs {
        source.push_str(&format!(".eabi_attribute {tag}, {value}\n"));
    }
    source.push_str(&format!(".text\n.globl f{index}\nf{index}: bx lr\n"));
    let src = dir.join(format!("o{index}.s"));
    let obj = dir.join(format!("o{index}.o"));
    std::fs::write(&src, source).unwrap();
    let out = Command::new("llvm-mc")
        .args(["-triple=armv4t-linux-gnueabi", "-filetype=obj", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::read(obj).unwrap()
}

/// GNU-mode merge of one object per attribute list, in order.
fn merge(inputs: &[&[(u64, u64)]]) -> anyhow::Result<Attributes> {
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
            let index = object.attributes_section.expect(".ARM.attributes").get() as usize;
            InputSectionId::from_usize_unchecked(file, index)
        })
        .collect();
    let merged = merge_attributes_for(&files, &sections, (false, false), |_, _| {})?;
    let string = |tag: u64| matches!(tag, 4 | 5 | 65 | 67) || object_attributes::is_string(tag);
    object_attributes::parse(&merged, b"aeabi", false, string, &mut BTreeMap::new())
}

/// Severity: wrong-output (incompatible objects linked).
/// GNU ld refuses any Tag_ABI_WMMX_args mismatch ("error: X uses iWMMXt
/// register arguments, Y does not"): the objects pass arguments in different
/// registers.
/// Repro: `.eabi_attribute 29, 1` in o0.o, nothing in o1.o;
/// `arm-linux-gnueabihf-ld -e 0 o0.o o1.o` fails; bald links and writes
/// Tag_ABI_WMMX_args: WMMX registers.
/// Offending code: bald-arm-attributes/src/lib.rs `merge_for` (tag 29 falls
/// into the generic largest-value arm).
#[test]
fn a34_attrs_01_wmmx_args_mismatch_is_refused() {
    if !have_llvm_mc() {
        return;
    }
    assert!(merge(&[&[(29, 1)], &[(6, 2)]]).is_err());
    assert!(merge(&[&[(6, 2)], &[(29, 1)]]).is_err());
    assert_eq!(int(&merge(&[&[(29, 1)], &[(29, 1), (6, 2)]]).unwrap(), 29), 1);
}

/// Severity: wrong-output (incompatible objects linked).
/// GNU ld refuses two inputs whose nonzero Tag_ABI_FP_16bit_format values
/// differ ("fp16 format mismatch between X and Y"): IEEE and alternative
/// half precision cannot share data.
/// Repro: `.eabi_attribute 38, 1` in o0.o, `.eabi_attribute 38, 2` in o1.o;
/// GNU fails, bald writes the larger value (Alternative Format).
/// Offending code: bald-arm-attributes/src/lib.rs `merge_for`.
#[test]
fn a34_attrs_02_fp16_format_mismatch_is_refused() {
    if !have_llvm_mc() {
        return;
    }
    assert!(merge(&[&[(38, 1)], &[(38, 2)]]).is_err());
    assert_eq!(int(&merge(&[&[(38, 2)], &[(6, 2)]]).unwrap(), 38), 2);
}

/// Severity: wrong-output.
/// GNU ld keeps the first nonzero Tag_PCS_config and only warns
/// ("conflicting platform configuration") about a later different one.
/// Repro: `.eabi_attribute 13, 1` (bare platform) in o0.o, `13, 3` (Linux
/// DSO) in o1.o; GNU writes "Bare platform", bald writes "Linux DSO".
/// Offending code: bald-arm-attributes/src/lib.rs `merge_for` (largest value).
#[test]
fn a34_attrs_03_pcs_config_keeps_the_first_platform() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(13, 1)], &[(13, 3)]]).unwrap(), 13), 1);
    assert_eq!(int(&merge(&[&[(6, 2)], &[(13, 3)]]).unwrap(), 13), 3);
}

/// Severity: wrong-output.
/// GNU ld treats Tag_ABI_enum_size 3 (forced to int, "compatible with
/// anything") like unused: a later input's specific size replaces it.
/// Repro: `.eabi_attribute 26, 3` in o0.o, `26, 1` (small) in o1.o; GNU writes
/// "small", bald keeps "forced to int".
/// Offending code: bald-arm-attributes/src/lib.rs `merge_for`
/// (TAG_ABI_ENUM_SIZE only replaced when the output is 0).
#[test]
fn a34_attrs_04_forced_wide_enums_take_the_input_size() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(26, 3)], &[(26, 1)]]).unwrap(), 26), 1);
    assert_eq!(int(&merge(&[&[(26, 3)], &[(26, 2)]]).unwrap(), 26), 2);
}

/// Severity: wrong-output.
/// GNU ld merges Tag_Virtualization_use as two bits (TrustZone, virtualization
/// extensions): different nonzero values up to 3 give 3.
/// Repro: `.eabi_attribute 68, 1` in o0.o, `68, 2` in o1.o; GNU writes
/// "TrustZone and Virtualization Extensions" (3), bald writes 2.
/// Offending code: bald-arm-attributes/src/lib.rs `merge_for` (largest value).
#[test]
fn a34_attrs_05_virtualization_use_unions_the_bits() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(68, 1)], &[(68, 2)]]).unwrap(), 68), 3);
}

/// Severity: wrong-output.
/// GNU ld never writes Tag_MPextension_use_legacy (70): it moves an input's
/// value to Tag_MPextension_use (42), refusing an input whose two tags differ.
/// Repro: `.eabi_attribute 70, 1` in o0.o; GNU's output has
/// Tag_MPextension_use: Allowed, bald's Tag_MPextension_use_legacy.
/// Offending code: bald-arm-attributes/src/lib.rs `merge_for` (tag 70 copied).
#[test]
fn a34_attrs_06_legacy_mpextension_moves_to_the_current_tag() {
    if !have_llvm_mc() {
        return;
    }
    for inputs in [&[&[(70u64, 1u64)][..], &[(6, 2)]][..], &[&[(6, 2)], &[(70, 1)]]] {
        let merged = merge(inputs).unwrap();
        assert_eq!((int(&merged, 42), merged.contains_key(&70)), (1, false));
    }
}

/// Severity: wrong-output.
/// GNU ld's Tag_DSP_extension merge depends on the architecture: an input
/// older than v5TE (or M-profile without DSP) leaves the output alone, and
/// the output drops the tag when DSP is part of its architecture
/// (v5TE+ A/R/S profile, or v7E-M).
/// Repro: o0.o `Tag_CPU_arch 2` (v4T), o1.o `Tag_CPU_arch 2, Tag_DSP_extension
/// 1`; GNU writes no Tag_DSP_extension, bald writes Allowed. Also o0.o v4T
/// with DSP 1 + o1.o v7-A: GNU drops it.
/// Offending code: bald-arm-attributes/src/lib.rs `merge_for` (largest value).
#[test]
fn a34_attrs_07_dsp_extension_follows_the_architecture() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(6, 2)], &[(6, 2), (46, 1)]]).unwrap(), 46), 0);
    assert_eq!(int(&merge(&[&[(6, 2), (46, 1)], &[(6, 10), (7, 65)]]).unwrap(), 46), 0);
}

/// Severity: wrong-output.
/// GNU ld merges Tag_DIV_use through `elf32_arm_attributes_forbid_div` /
/// `accept_div`, which read the architecture: 0 means "as the architecture
/// allows", so v4T with 0 forbids division and v7-R with 0 allows it.
/// Repro: o0.o `6, 2; 44, 0` (v4T), o1.o `6, 10; 7, 82; 44, 1` (v7-R, not
/// allowed); GNU's output has no Tag_DIV_use (0), bald writes 1. o0.o v4T
/// with 44 = 1 and o1.o v7-R with 44 = 0: GNU writes 0, bald 1.
/// Offending code: bald-arm-attributes/src/lib.rs `merge_for` (largest value).
#[test]
fn a34_attrs_08_div_use_follows_the_architecture() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(6, 2), (44, 0)], &[(6, 10), (7, 82), (44, 1)]]).unwrap(), 44), 0);
    assert_eq!(int(&merge(&[&[(6, 2), (44, 1)], &[(6, 10), (7, 82), (44, 0)]]).unwrap(), 44), 0);
}

/// Severity: wrong-output (incompatible objects linked).
/// GNU ld refuses an input with Tag_ABI_PCS_RW_data 2 (SB-relative) when the
/// output's Tag_ABI_PCS_R9_use is neither SB (1) nor unused (3): "SB
/// relative addressing conflicts with use of R9".
/// Repro: o0.o `.eabi_attribute 14, 0` (R9 is a general register), o1.o
/// `.eabi_attribute 15, 2`; GNU fails, bald links.
/// Offending code: bald-arm-attributes/src/lib.rs `merge_for`.
#[test]
fn a34_attrs_09_sb_relative_data_conflicts_with_r9_use() {
    if !have_llvm_mc() {
        return;
    }
    assert!(merge(&[&[(6, 2)], &[(15, 2)]]).is_err());
    assert!(merge(&[&[(14, 1)], &[(15, 2), (14, 1)]]).is_ok());
}

/// Severity: wrong-output.
/// GNU ld's attribute merge is not idempotent: the first input's
/// Tag_ABI_HardFP_use 3 without Tag_FP_arch is dropped, but a second
/// identical input then brings it back (the FP_arch arm copies HardFP_use
/// when the output has no FP architecture). bald skips an input whose
/// section bytes equal the previous one, so the second input is never
/// merged.
/// Repro: o0.o and o1.o both `.eabi_attribute 27, 3`; GNU writes
/// Tag_ABI_HardFP_use: Deprecated, bald writes nothing.
/// Offending code: bald-arm-attributes/src/lib.rs `merge_attributes_for`
/// (`previous == Some(bytes)` skip).
#[test]
fn a34_attrs_10_identical_inputs_are_still_merged() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(27, 3)], &[(27, 3)]]).unwrap(), 27), 3);
}

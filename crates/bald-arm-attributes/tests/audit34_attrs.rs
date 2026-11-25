//! `.ARM.attributes` merging (GNU personality) against GNU ld 2.42 (`arm-linux-gnueabihf-ld`, elf32-arm.c
//! `elf32_arm_merge_eabi_attributes`).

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

#[test]
fn a34_attrs_01_wmmx_args_mismatch_is_refused() {
    if !have_llvm_mc() {
        return;
    }
    assert!(merge(&[&[(29, 1)], &[(6, 2)]]).is_err());
    assert!(merge(&[&[(6, 2)], &[(29, 1)]]).is_err());
    assert_eq!(int(&merge(&[&[(29, 1)], &[(29, 1), (6, 2)]]).unwrap(), 29), 1);
}

#[test]
fn a34_attrs_02_fp16_format_mismatch_is_refused() {
    if !have_llvm_mc() {
        return;
    }
    assert!(merge(&[&[(38, 1)], &[(38, 2)]]).is_err());
    assert_eq!(int(&merge(&[&[(38, 2)], &[(6, 2)]]).unwrap(), 38), 2);
}

#[test]
fn a34_attrs_03_pcs_config_keeps_the_first_platform() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(13, 1)], &[(13, 3)]]).unwrap(), 13), 1);
    assert_eq!(int(&merge(&[&[(6, 2)], &[(13, 3)]]).unwrap(), 13), 3);
}

#[test]
fn a34_attrs_04_forced_wide_enums_take_the_input_size() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(26, 3)], &[(26, 1)]]).unwrap(), 26), 1);
    assert_eq!(int(&merge(&[&[(26, 3)], &[(26, 2)]]).unwrap(), 26), 2);
}

#[test]
fn a34_attrs_05_virtualization_use_unions_the_bits() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(68, 1)], &[(68, 2)]]).unwrap(), 68), 3);
}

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

#[test]
fn a34_attrs_07_dsp_extension_follows_the_architecture() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(6, 2)], &[(6, 2), (46, 1)]]).unwrap(), 46), 0);
    assert_eq!(int(&merge(&[&[(6, 2), (46, 1)], &[(6, 10), (7, 65)]]).unwrap(), 46), 0);
}

#[test]
fn a34_attrs_08_div_use_follows_the_architecture() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(6, 2), (44, 0)], &[(6, 10), (7, 82), (44, 1)]]).unwrap(), 44), 0);
    assert_eq!(int(&merge(&[&[(6, 2), (44, 1)], &[(6, 10), (7, 82), (44, 0)]]).unwrap(), 44), 0);
}

#[test]
fn a34_attrs_09_sb_relative_data_conflicts_with_r9_use() {
    if !have_llvm_mc() {
        return;
    }
    assert!(merge(&[&[(6, 2)], &[(15, 2)]]).is_err());
    assert!(merge(&[&[(14, 1)], &[(15, 2), (14, 1)]]).is_ok());
}

#[test]
fn a34_attrs_10_identical_inputs_are_still_merged() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(int(&merge(&[&[(27, 3)], &[(27, 3)]]).unwrap(), 27), 3);
}

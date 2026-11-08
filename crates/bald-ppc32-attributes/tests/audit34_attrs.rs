//! Round-34 audit of PowerPC `.gnu.attributes` merging against GNU ld 2.42
//! (`powerpc-linux-gnu-ld`, `_bfd_elf_ppc_merge_fp_attributes` and
//! `ppc_elf_merge_obj_attributes`).

use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_attrs::object_attributes::{self, Attributes};
use bald_ppc32_attributes::merge_attributes;
use std::collections::BTreeMap;
use std::process::Command;

fn have_llvm_mc() -> bool {
    Command::new("llvm-mc").arg("--version").output().is_ok_and(|o| o.status.success())
}

fn merge(inputs: &[&[(u64, u64)]]) -> anyhow::Result<Attributes> {
    let dir = tempfile::tempdir().unwrap();
    let mut data = Vec::new();
    for (index, attrs) in inputs.iter().enumerate() {
        let mut source = String::new();
        for (tag, value) in attrs.iter() {
            source.push_str(&format!(".gnu_attribute {tag}, {value}\n"));
        }
        source.push_str(&format!(".text\n.globl f{index}\nf{index}: blr\n"));
        let src = dir.path().join(format!("o{index}.s"));
        let obj = dir.path().join(format!("o{index}.o"));
        std::fs::write(&src, source).unwrap();
        let out = Command::new("llvm-mc")
            .args(["-triple=powerpc-linux-gnu", "-filetype=obj", "-o"])
            .arg(&obj)
            .arg(&src)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        data.push(std::fs::read(obj).unwrap());
    }
    let storage = LinkStorage::new();
    let names: Vec<String> = (0..data.len()).map(|i| format!("o{i}.o")).collect();
    let files: Vec<FileRef<'_>> =
        data.iter().zip(&names).map(|(bytes, name)| &*parse_object(&storage, name, bytes).unwrap()).collect();
    let sections: Vec<InputSectionId> = files
        .iter()
        .enumerate()
        .map(|(file, object)| {
            let index =
                object.sections.iter().position(|s| object.section_name(s) == b".gnu.attributes").expect("attributes");
            InputSectionId::from_usize_unchecked(file, index)
        })
        .collect();
    let merged = merge_attributes(&files, &sections, |_, _| {})?;
    object_attributes::parse(&merged, b"gnu", true, object_attributes::is_string, &mut BTreeMap::new())
}

/// Severity: wrong-output (and a valid link refused).
/// GNU ld reads only the defined fields of the three PowerPC tags
/// (Tag_GNU_Power_ABI_FP & 0xf, Vector & 3, Struct_Return 1 or 2), ignores
/// the unknown struct-return value 3 (a warning), and passes no other tag
/// on: an output never carries Tag_unknown_6 or undefined value bits.
/// Repro: `.gnu_attribute 6, 1` in o0.o: GNU's output has no
/// `.gnu.attributes` tag, bald's Tag_unknown_6. `.gnu_attribute 4, 16` with
/// `4, 1`: GNU "hard float", bald "(0x11), hard float". `.gnu_attribute 12, 3`
/// with `12, 1`: GNU links (r3/r4), bald refuses "different small-struct
/// return ABI".
/// Offending code: bald-ppc32-attributes/src/lib.rs `merge` (copies every
/// input tag, merges whole values).
#[test]
fn a34_attrs_14_ppc_attributes_keep_only_the_known_fields() {
    if !have_llvm_mc() {
        return;
    }
    assert_eq!(merge(&[&[(6, 1)], &[(4, 1)]]).unwrap(), BTreeMap::from([(4, object_attributes::Value::Int(1))]));
    assert_eq!(merge(&[&[(4, 16)], &[(4, 1)]]).unwrap(), BTreeMap::from([(4, object_attributes::Value::Int(1))]));
    assert_eq!(merge(&[&[(12, 3)], &[(12, 1)]]).unwrap(), BTreeMap::from([(12, object_attributes::Value::Int(1))]));
    assert_eq!(merge(&[&[(8, 4)]]).unwrap(), BTreeMap::new());
}

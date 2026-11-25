#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have_llvm_mc() -> bool {
    Command::new("llvm-mc").arg("--version").output().is_ok_and(|o| o.status.success())
}

fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Byte offset of `e_flags` and whether the file is big-endian.
fn flags_at(image: &[u8]) -> (usize, bool) {
    (if image[4] == 2 { 48 } else { 36 }, image[5] == 2)
}

/// An object for `triple` defining `sym` (with `insn` as its body), its
/// `e_flags` set to `flags`.
fn object(dir: &Path, triple: &str, name: &str, insn: &str, flags: u32) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!(".text\n.globl {name}\n{name}: {insn}\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", &format!("-triple={triple}"), "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    let mut image = std::fs::read(&obj).unwrap();
    let (at, big) = flags_at(&image);
    image[at..at + 4].copy_from_slice(&if big { flags.to_be_bytes() } else { flags.to_le_bytes() });
    std::fs::write(&obj, image).unwrap();
    obj
}

fn link(dir: &Path, flavor: &str, objects: &[&Path]) -> (Output, Option<u32>) {
    let out = dir.join(format!("{flavor}.out"));
    let _ = std::fs::remove_file(&out);
    let result = Command::new(driver(dir, flavor))
        .env("BALD_CACHE", "0")
        .args(["-e", "0", "-o"])
        .arg(&out)
        .args(objects)
        .output()
        .unwrap();
    let flags = std::fs::read(&out).ok().map(|image| {
        let (at, big) = flags_at(&image);
        let word: [u8; 4] = image[at..at + 4].try_into().unwrap();
        if big { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) }
    });
    (result, flags)
}

/// GNU ld 2.42 ORs EF_ARM_ABI_FLOAT_SOFT into a final ARM output whose
/// inputs carry no `.ARM.attributes` (no input says arguments go in VFP
/// registers), as ld.lld 23 does; bald's GNU personality only derives the
/// float bit from merged attributes and leaves it out otherwise.
#[test]
fn a34_attrs_15_arm_without_attributes_is_soft_float() {
    if !have_llvm_mc() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = object(dir.path(), "armv7-linux-gnueabi", "f", "bx lr", 0x0500_0000);
    let (out, flags) = link(dir.path(), "ld", &[&obj]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(flags, Some(0x0500_0200));
}

/// GNU ld 2.42 (x86-64, i386, s390x) and ld.lld 23 (x86-64, i386, s390x,
/// AArch64, ppc32) define no e_flags merge for these machines and write 0;
/// bald copies the first object's e_flags into the output.
#[test]
fn a34_attrs_16_machines_without_a_flags_merge_write_zero() {
    if !have_llvm_mc() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (triple, insn, flavors) in [
        ("x86_64-linux-gnu", "ret", &["ld", "ld.lld"][..]),
        ("i686-linux-gnu", "ret", &["ld", "ld.lld"][..]),
        ("s390x-linux-gnu", "br %r14", &["ld", "ld.lld"][..]),
        ("aarch64-linux-gnu", "ret", &["ld.lld"][..]),
        ("powerpc-linux-gnu", "blr", &["ld.lld"][..]),
    ] {
        let obj = object(dir.path(), triple, "f", insn, 1);
        for flavor in flavors {
            let (out, flags) = link(dir.path(), flavor, &[&obj]);
            assert!(out.status.success(), "{triple} {flavor}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(flags, Some(0), "{triple} as {flavor}");
        }
    }
}

/// GNU ld 2.42 `ppc_elf_merge_private_bfd_data`: a -mrelocatable object
/// (EF_PPC_RELOCATABLE 0x10000) cannot be linked with normal code, the
/// output is -mrelocatable-lib (0x8000) only when every input is, EF_PPC_EMB
/// is ORed, and any other differing bit is refused ("uses different e_flags
/// fields than previous modules").
#[test]
fn a34_attrs_17_ppc32_header_flags_merge_like_gnu() {
    if !have_llvm_mc() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let lib = object(dir.path(), "powerpc-linux-gnu", "a", "blr", 0x8000);
    let reloc = object(dir.path(), "powerpc-linux-gnu", "b", "blr", 0x10000);
    let plain = object(dir.path(), "powerpc-linux-gnu", "c", "blr", 0);
    let odd = object(dir.path(), "powerpc-linux-gnu", "d", "blr", 1);
    let (out, flags) = link(dir.path(), "ld", &[&lib, &reloc]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(flags, Some(0x10000));
    assert!(!link(dir.path(), "ld", &[&plain, &reloc]).0.status.success());
    assert!(!link(dir.path(), "ld", &[&plain, &odd]).0.status.success());
}

/// Both references refuse a ppc64 object with e_flags bits other than the
/// ABI version: GNU ld 2.42 "failed to merge target specific data", ld.lld
/// 23 "unrecognized e_flags: 128".
#[test]
fn a34_attrs_18_ppc64_unknown_header_flags_are_refused() {
    if !have_llvm_mc() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = object(dir.path(), "powerpc64le-linux-gnu", "f", "blr", 0x80);
    for flavor in ["ld", "ld.lld"] {
        assert!(!link(dir.path(), flavor, &[&obj]).0.status.success(), "{flavor}");
    }
}

/// GNU ld 2.42 takes the ppc64 output's ABI version from the inputs: with no
/// input naming one (assembler output without `.abiversion`, e_flags 0) the
/// output says 0, and little-endian ELFv1 inputs give an ELFv1 output.
#[test]
fn a34_attrs_19_ppc64_output_abi_version_follows_the_inputs() {
    if !have_llvm_mc() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let none = object(dir.path(), "powerpc64le-linux-gnu", "f", "blr", 0);
    let (out, flags) = link(dir.path(), "ld", &[&none]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(flags, Some(0));
    let v1 = object(dir.path(), "powerpc64le-linux-gnu", "g", "blr", 1);
    assert_eq!(link(dir.path(), "ld", &[&v1]).1, Some(1));
}

/// ld.lld 23 ignores the input EABI version (it always writes version 5);
/// GNU ld 2.42 links EABI version 4 objects, alone or with version 5 ones.
#[test]
fn a34_attrs_20_arm_eabi_version_4_objects_link() {
    if !have_llvm_mc() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let v4 = object(dir.path(), "armv7-linux-gnueabi", "f", "bx lr", 0x0400_0000);
    let v5 = object(dir.path(), "armv7-linux-gnueabi", "g", "bx lr", 0x0500_0000);
    for flavor in ["ld", "ld.lld"] {
        let (out, _) = link(dir.path(), flavor, &[&v5, &v4]);
        assert!(out.status.success(), "{flavor}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// GNU ld 2.42 does not compare EABI v5 inputs' float-ABI header bits: it
/// refuses hard/soft mixes from Tag_ABI_VFP_args and derives the output's
/// bit from the merged attributes. Objects without attributes (e.g. `clang
/// --target=armv7-linux-gnueabihf -c x.s` sets EF_ARM_ABI_FLOAT_HARD but
/// writes no Tag_ABI_VFP_args) therefore link with soft-float ones.
#[test]
fn a34_attrs_21_arm_float_header_bits_are_not_compared() {
    if !have_llvm_mc() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let hard = object(dir.path(), "armv7-linux-gnueabi", "f", "bx lr", 0x0500_0400);
    let soft = object(dir.path(), "armv7-linux-gnueabi", "g", "bx lr", 0x0500_0200);
    let (out, _) = link(dir.path(), "ld", &[&hard, &soft]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// Neither reference validates unknown SPARC64 e_flags bits: GNU ld 2.42
/// keeps them (0x80000000 → 0x80000000) and ld.lld 23 writes 0.
#[test]
fn a34_attrs_22_sparc64_unknown_header_flags_link() {
    if !have_llvm_mc() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = object(dir.path(), "sparcv9-linux-gnu", "f", "retl", 0x8000_0000);
    for (flavor, want) in [("ld", 0x8000_0000), ("ld.lld", 0)] {
        let (out, flags) = link(dir.path(), flavor, &[&obj]);
        assert!(out.status.success(), "{flavor}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(flags, Some(want), "{flavor}");
    }
}

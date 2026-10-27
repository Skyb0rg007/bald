//! RISC-V options, header flags and attributes as GNU ld and ld.lld treat
//! them, and the c.lui relocation.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld};

fn compile(dir: &Path, name: &str, march: &str, source: &str) -> Option<PathBuf> {
    let source_path = dir.join(format!("{name}.s"));
    std::fs::write(&source_path, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args([
            "-target",
            "riscv64-linux-gnu",
            &format!("-march={march}"),
            "-c",
        ])
        .arg(source_path)
        .arg("-o")
        .arg(&object)
        .output();
    output
        .is_ok_and(|output| output.status.success())
        .then_some(object)
}

/// Runs bald as `flavor` (`ld` or `ld.lld`).
fn link(dir: &Path, flavor: &str, args: &[&str], inputs: &[&Path], out: &str) -> Output {
    let program = dir.join(flavor);
    if !program.exists() {
        std::os::unix::fs::symlink(bald_executable(), &program).unwrap();
    }
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "--threads=1", "-o"])
        .arg(dir.join(out))
        .args(args)
        .args(inputs)
        .output()
        .unwrap()
}

fn link_ok(dir: &Path, flavor: &str, args: &[&str], inputs: &[&Path], out: &str) -> PathBuf {
    let output = link(dir, flavor, args, inputs, out);
    assert!(output.status.success(), "{flavor} {args:?}: {output:?}");
    dir.join(out)
}

fn setup() -> Option<tempfile::TempDir> {
    let dir = tempfile::tempdir().unwrap();
    if compile(dir.path(), "probe", "rv64gc", ".text\nret\n").is_none() {
        eprintln!("skip: clang's riscv64 assembler unavailable");
        return None;
    }
    Some(dir)
}

fn insn16(image: &Path, va: u64) -> u16 {
    let bytes = read_at_va(image, va, 2);
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn insn32(image: &Path, va: u64) -> u32 {
    let bytes = read_at_va(image, va, 4);
    u32::from_le_bytes(bytes.try_into().unwrap())
}

#[test]
fn rvc_lui_writes_c_lui_or_c_li_and_checks_range() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    // LLVM 22's .reloc parser lacks R_RISCV_RVC_LUI (and numeric kinds).
    // Assemble a HI20 placeholder, then replace its ELF64 relocation type.
    let source = ".text\n.globl _start\n_start:\n.2byte 0x6501\n\
                  .reloc .-2, R_RISCV_HI20, v\nret\n";
    let object = compile(dir, "rvc_lui", "rv64gc", source).unwrap();
    let mut bytes = std::fs::read(&object).unwrap();
    let sections = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let width = u16::from_le_bytes(bytes[58..60].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let mut replaced = 0;
    for index in 0..count {
        let header = sections + index * width;
        if u32::from_le_bytes(bytes[header + 4..header + 8].try_into().unwrap()) != 4 {
            continue;
        }
        let start =
            u64::from_le_bytes(bytes[header + 24..header + 32].try_into().unwrap()) as usize;
        let size = u64::from_le_bytes(bytes[header + 32..header + 40].try_into().unwrap()) as usize;
        for record in bytes[start..start + size]
            .as_chunks_mut::<24>()
            .0
            .iter_mut()
        {
            if u32::from_le_bytes(record[8..12].try_into().unwrap()) == 26 {
                record[8..12].copy_from_slice(&46u32.to_le_bytes());
                replaced += 1;
            }
        }
    }
    assert_eq!(replaced, 1);
    std::fs::write(&object, bytes).unwrap();
    for flavor in ["ld", "ld.lld"] {
        for (value, expected) in [
            // (0x12345 + 0x800) >> 12 = 0x12: c.lui a0, 0x12.
            ("0x12345", 0x6549),
            // A negative high part sets imm[17].
            ("-0x1000", 0x757d),
            // A zero high part cannot be a c.lui: c.li a0, 0.
            ("0x100", 0x4501),
        ] {
            let defsym = format!("v={value}");
            let args = ["-static", "--no-relax", "-e", "_start", "--defsym", &defsym];
            let image = link_ok(dir, flavor, &args, &[&object], "rvc_lui.out");
            let start = sym_addr(&image, "_start");
            assert_eq!(insn16(&image, start), expected, "{flavor} v={value}");
        }
        let args = [
            "-static",
            "--no-relax",
            "-e",
            "_start",
            "--defsym",
            "v=0x40000",
        ];
        let output = link(dir, flavor, &args, &[&object], "rvc_lui.out");
        assert!(
            !output.status.success(),
            "{flavor} accepted an out-of-range c.lui"
        );
    }
}

#[test]
fn ld_lld_relaxes_only_absolute_accesses_to_gp_and_only_on_request() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let source = ".text\n.globl _start\n_start:\n.option push\n.option norelax\n\
                  lla gp, __global_pointer$\n.option pop\n\
                  lla a0, s1\nlui a1, %hi(s1)\nlw a1, %lo(s1)(a1)\nret\n\
                  .section .sdata,\"aw\"\n.zero 64\ns1: .word 1\n";
    let object = compile(dir, "gp", "rv64gc", source).unwrap();
    let args = ["-static", "-e", "_start"];
    let image = link_ok(dir, "ld.lld", &args, &[&object], "gp.out");
    let start = sym_addr(&image, "_start");
    // auipc a0; addi a0; lui a1; lw a1.
    assert_eq!(insn32(&image, start + 8) & 0x7f, 0x17);
    assert_eq!(insn32(&image, start + 16) & 0x7f, 0x37);
    let args = ["-static", "-e", "_start", "--relax-gp"];
    let image = link_ok(dir, "ld.lld", &args, &[&object], "gp.out");
    // The PC-relative pair stays; the lui goes and the lw reads gp (x3).
    assert_eq!(insn32(&image, start + 8) & 0x7f, 0x17);
    let lw = insn32(&image, start + 16);
    assert_eq!((lw & 0x7f, (lw >> 15) & 0x1f), (0x03, 3), "{lw:#x}");
}

#[test]
fn ld_lld_leaves_shared_object_flags_out_of_the_header() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let library = compile(dir, "lib", "rv64gc", ".text\n.globl f\nf: ret\n").unwrap();
    let main = ".text\n.globl _start\n_start:\ncall f\n";
    let main = compile(dir, "main", "rv64g", main).unwrap();
    let shared = link_ok(dir, "ld", &["-shared"], &[&library], "lib.so");
    for (flavor, flags) in [("ld", "0x5"), ("ld.lld", "0x4")] {
        let image = link_ok(dir, flavor, &[], &[&main, &shared], "dyn.out");
        let header = readelf_stdout(&["-h"], &image);
        let line = header.lines().find(|line| line.contains("Flags:")).unwrap();
        assert!(line.contains(&format!("{flags},")), "{flavor}: {line}");
    }
}

#[test]
fn gnu_uleb128_check_options_are_accepted() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let object = compile(
        dir,
        "start",
        "rv64gc",
        ".text\n.globl _start\n_start: ret\n",
    )
    .unwrap();
    for option in ["--check-uleb128", "--no-check-uleb128"] {
        link_ok(dir, "ld", &[option], &[&object], "uleb.out");
    }
}

#[test]
fn privileged_spec_versions_merge_as_each_linker_does() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    let version = |name: &str, minor: u32| {
        let source =
            format!(".attribute 8, 1\n.attribute 10, {minor}\n.text\n.globl {name}\n{name}: ret\n");
        compile(dir, name, "rv64gc", &source).unwrap()
    };
    let (old, new) = (version("_start", 11), version("other", 12));
    for inputs in [[&old, &new], [&new, &old]] {
        let inputs = [inputs[0].as_path(), inputs[1].as_path()];
        // GNU ld keeps the newest version; ld.lld drops the conflicting tag.
        for (flavor, minor) in [("ld", Some("12")), ("ld.lld", None)] {
            let image = link_ok(dir, flavor, &["-e", "_start"], &inputs, "priv.out");
            let attributes = readelf_stdout(&["-A"], &image);
            assert!(
                attributes.contains("Tag_RISCV_priv_spec: 1"),
                "{attributes}"
            );
            let found = attributes
                .lines()
                .find_map(|line| line.trim().strip_prefix("Tag_RISCV_priv_spec_minor: "));
            assert_eq!(found, minor, "{flavor}: {attributes}");
        }
    }
}

/// An object whose `.riscv.attributes` holds exactly `arch`: the section is
/// written byte by byte, so no assembler normalizes the string first.
fn raw_arch_object(dir: &Path, name: &str, arch: &str) -> PathBuf {
    let mut payload = vec![5];
    payload.extend_from_slice(arch.as_bytes());
    payload.push(0);
    let mut subsection = vec![1];
    subsection.extend_from_slice(&(5 + payload.len() as u32).to_le_bytes());
    subsection.extend_from_slice(&payload);
    let mut section = vec![b'A'];
    section.extend_from_slice(&(10 + subsection.len() as u32).to_le_bytes());
    section.extend_from_slice(b"riscv\0");
    section.extend_from_slice(&subsection);
    let bytes: Vec<String> = section.iter().map(u8::to_string).collect();
    let source = format!(
        ".text\n.globl {name}\n{name}: ret\n.section .riscv.attributes,\"\",@0x70000003\n.byte {}\n",
        bytes.join(",")
    );
    // llvm-mc, unlike the clang driver, adds no build attributes of its own.
    let source_path = dir.join(format!("{name}.s"));
    std::fs::write(&source_path, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let status = Command::new("llvm-mc")
        .args(["-triple=riscv64", "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&source_path)
        .status()
        .unwrap();
    assert!(status.success());
    object
}

fn output_arch(image: &Path) -> String {
    let attributes = readelf_stdout(&["-A"], image);
    attributes
        .lines()
        .find_map(|line| line.trim().strip_prefix("Tag_RISCV_arch: "))
        .unwrap_or_else(|| panic!("no Tag_RISCV_arch: {attributes}"))
        .trim_matches('"')
        .to_owned()
}

#[test]
fn ld_lld_writes_implied_extensions_into_the_output_arch() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    // Inputs, then LLD 23's output string. GNU ld writes the merged inputs.
    let cases: &[(&[&str], &str)] = &[
        (
            &["rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0"],
            "rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0_zaamo1p0_zalrsc1p0_zca1p0_zcd1p0",
        ),
        (
            &["rv64i2p1_m2p0_a2p1_c2p0"],
            "rv64i2p1_m2p0_a2p1_c2p0_zmmul1p0_zaamo1p0_zalrsc1p0_zca1p0",
        ),
        // Merged first, then expanded: the three bit-manipulation parts make B.
        (
            &["rv64i2p1_zba1p0", "rv64i2p1_zbb1p0", "rv64i2p1_zbs1p0"],
            "rv64i2p1_b1p0_zba1p0_zbb1p0_zbs1p0",
        ),
        (
            &["rv64i2p1_v1p0"],
            "rv64i2p1_f2p2_d2p2_v1p0_zicsr2p0_zve32f1p0_zve32x1p0_zve64d1p0_zve64f1p0_zve64x1p0_zvl128b1p0_zvl32b1p0_zvl64b1p0",
        ),
        (
            &["rv64i2p1_zfh1p0"],
            "rv64i2p1_f2p2_zicsr2p0_zfh1p0_zfhmin1p0",
        ),
        // Zca with D stands for C only beside Zcd.
        (
            &["rv64i2p1_d2p2_zca1p0_zcd1p0"],
            "rv64i2p1_f2p2_d2p2_c2p0_zicsr2p0_zca1p0_zcd1p0",
        ),
        // A version already present is kept; unknown extensions imply nothing.
        (
            &["rv64i2p1_m2p0", "rv64i2p1_m3p0_zmmul9p9_xfoo1p0"],
            "rv64i2p1_m3p0_zmmul9p9_xfoo1p0",
        ),
    ];
    for (index, (archs, expected)) in cases.iter().enumerate() {
        let inputs: Vec<PathBuf> = archs
            .iter()
            .enumerate()
            .map(|(at, arch)| {
                let name = if at == 0 {
                    "_start".to_owned()
                } else {
                    format!("s{index}_{at}")
                };
                raw_arch_object(dir, &name, arch)
            })
            .collect();
        let inputs: Vec<&Path> = inputs.iter().map(PathBuf::as_path).collect();
        let bald = link_ok(dir, "ld.lld", &[], &inputs, "bald.out");
        assert_eq!(output_arch(&bald), *expected, "{archs:?}");
        let lld = reference_lld(Flavor::LdLld)
            .args(&inputs)
            .arg("-o")
            .arg(dir.join("lld.out"))
            .output()
            .unwrap();
        assert!(lld.status.success(), "{lld:?}");
        assert_eq!(output_arch(&dir.join("lld.out")), *expected, "{archs:?}");
        if let [single] = archs {
            let gnu = link_ok(dir, "ld", &[], &inputs, "gnu.out");
            assert_eq!(output_arch(&gnu), *single);
        }
    }
}

#[test]
fn ld_lld_rejects_architectures_llvm_cannot_describe() {
    let Some(dir) = setup() else { return };
    let dir = dir.path();
    // `zcf` exists only on RV32, and Zvl needs a vector extension.
    for arch in ["rv64i2p1_f2p2_zcf1p0", "rv64i2p1_zvl128b1p0"] {
        let input = raw_arch_object(dir, "_start", arch);
        let lld = reference_lld(Flavor::LdLld)
            .arg(&input)
            .arg("-o")
            .arg(dir.join("lld.out"))
            .output()
            .unwrap();
        assert!(!lld.status.success(), "{arch}");
        let bald = link(dir, "ld.lld", &[], &[&input], "bald.out");
        assert!(!bald.status.success(), "{arch}: {bald:?}");
        link_ok(dir, "ld", &[], &[&input], "gnu.out");
    }
}

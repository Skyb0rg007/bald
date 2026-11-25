#![cfg(target_os = "linux")]
//! Round-13 audit of LoongArch (LA64 and LA32) and RISC-V 32 links: objects
//! from LLVM 23's code generator and assembler (with linker relaxation),
//! linked by bald and by LLD 23, run under qemu-user.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_lld::{Flavor, reference_lld_path};

/// The `llc` that ships with the Rust toolchain (LLVM 23), if it has the
/// LoongArch backend.
fn llc() -> Option<PathBuf> {
    let sysroot = Command::new("rustc").args(["--print", "sysroot"]).output().ok()?;
    let host = Command::new("rustc").args(["--print", "host-tuple"]).output().ok()?;
    let sysroot = String::from_utf8_lossy(&sysroot.stdout).trim().to_owned();
    let host = String::from_utf8_lossy(&host.stdout).trim().to_owned();
    let llc = Path::new(&sysroot).join("lib/rustlib").join(host).join("bin/llc");
    let version = Command::new(&llc).arg("--version").output().ok()?;
    String::from_utf8_lossy(&version.stdout).contains("loongarch32").then_some(llc)
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

/// Put an LA32 executable's loadable segments in an ELF64 container that
/// qemu-loongarch64 loads at the same addresses (LA32 code is LA64 code
/// below 2 GiB), and run it.
fn run_la32(image: &Path) -> Option<i32> {
    let data = std::fs::read(image).expect("read LA32 image");
    let u16_at = |o: usize| u16::from_le_bytes(data[o..o + 2].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
    let (entry, phoff, phnum) = (u32_at(24), u32_at(28) as usize, u16_at(44) as usize);
    let loads: Vec<[u32; 8]> = (0..phnum)
        .map(|i| std::array::from_fn(|k| u32_at(phoff + i * 32 + k * 4)))
        .filter(|p: &[u32; 8]| p[0] == 1)
        .collect();
    const DELTA: u64 = 0x1_0000;
    let mut out = vec![0u8; DELTA as usize];
    let mut put = |at: usize, bytes: &[u8]| out[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    put(16, &2u16.to_le_bytes());
    put(18, &258u16.to_le_bytes());
    put(20, &1u32.to_le_bytes());
    put(24, &u64::from(entry).to_le_bytes());
    put(32, &64u64.to_le_bytes());
    put(48, &0x43u32.to_le_bytes());
    put(52, &64u16.to_le_bytes());
    put(54, &56u16.to_le_bytes());
    put(56, &(loads.len() as u16).to_le_bytes());
    put(58, &64u16.to_le_bytes());
    for (i, p) in loads.iter().enumerate() {
        let at = 64 + i * 56;
        put(at, &1u32.to_le_bytes());
        put(at + 4, &p[6].to_le_bytes());
        let fields = [u64::from(p[1]) + DELTA, p[2].into(), p[2].into(), p[4].into(), p[5].into(), 0x1_0000];
        for (k, v) in fields.into_iter().enumerate() {
            put(at + 8 + k * 8, &v.to_le_bytes());
        }
    }
    out.extend_from_slice(&data);
    let wrapped = image.with_extension("la64");
    std::fs::write(&wrapped, out).expect("write wrapper");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapped, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Command::new("qemu-loongarch64-static").arg(&wrapped).status().ok()?.code()
}

/// LA32 startup code: `call` is the ordinary call pseudo-instruction.
const LA32_CALL: &str = r#"target triple = "loongarch32-unknown-elf"
module asm ".text"
module asm ".globl _start"
module asm "_start:"
module asm "  call main_fn"
module asm "  li.w $a7, 93"
module asm "  syscall 0"
module asm "main_fn:"
module asm "  li.w $a0, 42"
module asm "  ret"
"#;

/// Severity: rejection. Input: realistic-asm (LA32 startup code using the
/// `call` pseudo-instruction, assembled by LLVM 23; the same relocation is
/// what LLVM 23 emits for every call in `-mcmodel=medium` LA32 code).
///
/// On LoongArch32 LLVM 23's assembler expands `call sym` (and `call30`,
/// `tail30`) to `pcaddu12i $ra, %call30(sym)` + `jirl`, relocated by
/// `R_LARCH_CALL30` (type 127) with an `R_LARCH_RELAX` companion. LLD 23
/// resolves it (relaxing the pair to `bl`, or patching both instructions
/// with `--no-relax`) and the program runs (exit 42). bald knows no type
/// 127 — `bald-elf-loongarch` stops at `R_LARCH_TLS_GD_PCADD_LO12` (137) —
/// and refuses the object in both personalities ("an unknown LoongArch
/// relocation is not supported"), so no LA32 program whose assembly makes
/// a call links, although docs/compatibility.md lists LA32 as supported.
#[test]
fn la32_call30_from_the_call_pseudo_instruction_links() {
    let Some(llc) = llc() else {
        eprintln!("skipping: no LLVM 23 llc with the LoongArch backend");
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("start.ll"), LA32_CALL).expect("write IR");
    for (attr, extra) in [("+relax", None), ("-relax", Some("--no-relax"))] {
        let obj = dir.path().join(format!("start{attr}.o"));
        let st = Command::new(&llc)
            .args(["-filetype=obj", &format!("-mattr={attr}")])
            .arg(dir.path().join("start.ll"))
            .arg("-o")
            .arg(&obj)
            .status()
            .expect("run llc");
        assert!(st.success(), "llc failed");
        let reference = dir.path().join(format!("ref{attr}"));
        let mut cmd = Command::new(reference_lld_path(Flavor::LdLld));
        cmd.arg(&obj).arg("-o").arg(&reference).args(extra);
        assert!(cmd.status().expect("run LLD").success(), "LLD 23 links the object");
        let run = run_la32(&reference);
        if run.is_some() {
            assert_eq!(run, Some(42), "LLD's program runs");
        }
        for personality in ["ld.lld", "ld"] {
            let image = dir.path().join(format!("{personality}{attr}"));
            let out = Command::new(bald_as(dir.path(), personality))
                .env("BALD_CACHE", "0")
                .arg(&obj)
                .arg("-o")
                .arg(&image)
                .args(extra)
                .output()
                .expect("run bald");
            assert!(
                out.status.success(),
                "{personality} {attr}: LLD 23 links an LA32 `call` (R_LARCH_CALL30); bald refused: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            if run.is_some() {
                assert_eq!(run_la32(&image), Some(42), "{personality} {attr}: the call must reach main_fn");
            }
        }
    }
}

fn assemble(dir: &Path, bits: u32, name: &str, assembly: &str) -> PathBuf {
    let llc = llc().expect("LLVM LoongArch backend was already checked");
    let mut ir = format!("target triple = \"loongarch{bits}-unknown-elf\"\n");
    for line in assembly.lines() {
        ir.push_str(&format!("module asm \"{}\"\n", line.replace('\\', "\\5C").replace('"', "\\22")));
    }
    let input = dir.join(format!("{name}.ll"));
    let object = dir.join(format!("{name}.o"));
    std::fs::write(&input, ir).unwrap();
    let out =
        Command::new(llc).args(["-filetype=obj", "-mattr=+relax"]).arg(input).arg("-o").arg(&object).output().unwrap();
    assert!(out.status.success(), "LLVM assembly: {}", String::from_utf8_lossy(&out.stderr));
    object
}

fn linker(dir: &Path, personality: &str) -> PathBuf {
    if personality == "reference" { reference_lld_path(Flavor::LdLld) } else { bald_as(dir, personality) }
}

fn link_object(
    dir: &Path,
    personality: &str,
    object: &Path,
    name: &str,
    flags: &[&str],
) -> (PathBuf, std::process::Output) {
    let image = dir.join(name);
    let out = Command::new(linker(dir, personality))
        .env("BALD_CACHE", "0")
        .arg(object)
        .args(flags)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    (image, out)
}

fn words(image: &Path, symbol: &str) -> (u64, u32, u32) {
    use bald_test_support_base::elf_tools::{read_at_va, sym_addr};
    let place = sym_addr(image, symbol);
    let data = read_at_va(image, place, 8);
    (place, u32::from_le_bytes(data[..4].try_into().unwrap()), u32::from_le_bytes(data[4..].try_into().unwrap()))
}

fn call30_target(place: u64, first: u32, second: u32, bits: u32) -> u64 {
    let high = i64::from(((first >> 5 & 0xfffff) << 12) as i32);
    let low = i64::from(((second >> 10 & 0xffff) << 16) as i32 >> 16) * 4;
    let target = place.wrapping_add_signed(high + low);
    if bits == 32 { u64::from(target as u32) } else { target }
}

#[test]
fn call30_fields_preserve_registers_and_cover_signed_32bit_boundaries() {
    if llc().is_none() {
        eprintln!("skipping: no LLVM 23 llc with the LoongArch backend");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for bits in [32, 64] {
        for delta in [-(1i64 << 31), -0x1004, -0x1000, -4, 0, 4, 0x7fc, 0x800, 0xffc, 0x1000, (1i64 << 31) - 4] {
            let obj = assemble(
                dir.path(),
                bits,
                "field",
                &format!(
                    ".text\n.globl _start\n_start:\n.reloc ., R_LARCH_CALL30, .{delta:+}\n.word 0x1c00000c\n.word 0x4c000181\n"
                ),
            );
            for personality in ["reference", "ld.lld", "ld"] {
                let (image, out) = link_object(dir.path(), personality, &obj, "field.elf", &["--no-relax"]);
                assert!(out.status.success(), "{bits} {personality} {delta}: {}", String::from_utf8_lossy(&out.stderr));
                let (place, first, second) = words(&image, "_start");
                let expected = place.wrapping_add_signed(delta);
                assert_eq!(
                    call30_target(place, first, second, bits),
                    if bits == 32 { u64::from(expected as u32) } else { expected }
                );
                assert_eq!(first & !0x01ff_ffe0, 0x1c00000c & !0x01ff_ffe0);
                assert_eq!(second & !0x03ff_fc00, 0x4c000181 & !0x03ff_fc00);
                assert_eq!(second >> 20 & 0x3f, 0, "CALL30 low immediate is positive ten bits");
            }
        }
    }
    for delta in [-(1i64 << 31) - 4, 1i64 << 31, 1, 2, 3] {
        let obj = assemble(
            dir.path(),
            64,
            "overflow",
            &format!(
                ".text\n.globl _start\n_start:\n.reloc ., R_LARCH_CALL30, .{delta:+}\n.word 0x1c000001\n.word 0x4c000021\n"
            ),
        );
        for personality in ["reference", "ld.lld", "ld"] {
            let (_, out) = link_object(dir.path(), personality, &obj, "overflow.elf", &["--no-relax"]);
            assert!(!out.status.success(), "{personality} accepted {delta}");
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(error.contains("R_LARCH_CALL30") && !error.contains("panicked"), "{error}");
        }
    }
}

#[test]
fn call30_relaxes_calls_and_tail_calls_without_changing_the_target() {
    use bald_test_support_base::elf_tools::{read_at_va, sym_addr};
    if llc().is_none() {
        eprintln!("skipping: no LLVM 23 llc with the LoongArch backend");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for bits in [32, 64] {
        let obj = assemble(
            dir.path(),
            bits,
            "relax",
            ".text\n.globl _start,tail,callee\n_start:\n.reloc ., R_LARCH_CALL30, callee\n.reloc ., R_LARCH_RELAX\n.word 0x1c000001\n.word 0x4c000021\ntail:\n.reloc ., R_LARCH_CALL30, callee\n.reloc ., R_LARCH_RELAX\n.word 0x1c00000c\n.word 0x4c000180\ncallee:\nret\n",
        );
        for relax in [true, false] {
            for personality in ["reference", "ld.lld", "ld"] {
                let flags: &[&str] = if relax { &[] } else { &["--no-relax"] };
                let (image, out) = link_object(dir.path(), personality, &obj, "relax.elf", flags);
                assert!(out.status.success(), "{bits} {personality}: {}", String::from_utf8_lossy(&out.stderr));
                assert_eq!(sym_addr(&image, "tail") - sym_addr(&image, "_start"), if relax { 4 } else { 8 });
                for (site, opcode) in [("_start", 0x5400_0000), ("tail", 0x5000_0000)] {
                    let target = sym_addr(&image, "callee");
                    if relax {
                        let place = sym_addr(&image, site);
                        let word = u32::from_le_bytes(read_at_va(&image, place, 4).try_into().unwrap());
                        assert_eq!(word & 0xfc00_0000, opcode);
                        let scaled = ((word & 0x3ff) << 16) | (word >> 10 & 0xffff);
                        let delta = i64::from((scaled << 6) as i32 >> 6) * 4;
                        assert_eq!(place.wrapping_add_signed(delta), target);
                    } else {
                        let (place, first, second) = words(&image, site);
                        assert_eq!(call30_target(place, first, second, bits), target);
                    }
                }
            }
        }
    }
}

#[test]
fn call30_rejects_a_truncated_second_instruction() {
    if llc().is_none() {
        eprintln!("skipping: no LLVM 23 llc with the LoongArch backend");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for bits in [32, 64] {
        let obj = assemble(
            dir.path(),
            bits,
            "short",
            ".text\n.globl _start\n_start:\n.reloc ., R_LARCH_CALL30, _start\n.word 0x1c000001\n",
        );
        for personality in ["ld.lld", "ld"] {
            let (_, out) = link_object(dir.path(), personality, &obj, "short.elf", &["--no-relax"]);
            assert!(!out.status.success());
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(error.contains("outside its 4-byte section") && !error.contains("panicked"), "{error}");
        }
    }
}

#[test]
fn call30_icf_masks_both_immediates_but_keeps_call_and_tail_registers() {
    use bald_test_support_base::elf_tools::sym_addr;
    if llc().is_none() {
        eprintln!("skipping: no LLVM 23 llc with the LoongArch backend");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for bits in [32, 64] {
        let mut assembly = String::new();
        for (name, first, second) in
            [("f", 0x1c000001u32, 0x4c000021u32), ("g", 0x1c2468a1, 0x4c48d021), ("tail", 0x1c00000c, 0x4c000180)]
        {
            assembly.push_str(&format!(".section .text.{name},\"ax\",@progbits\n.globl {name}\n.type {name},@function\n{name}:\n.reloc ., R_LARCH_CALL30, callee\n.word {first}\n.word {second}\n"));
        }
        assembly
            .push_str(".section .text.callee,\"ax\",@progbits\n.globl callee\n.type callee,@function\ncallee:\nret\n");
        let obj = assemble(dir.path(), bits, "icf", &assembly);
        for personality in ["reference", "ld.lld"] {
            let (image, out) = link_object(
                dir.path(),
                personality,
                &obj,
                "icf.elf",
                &["--icf=all", "--no-relax", "--emit-relocs", "-e", "f"],
            );
            assert!(out.status.success(), "{personality}: {}", String::from_utf8_lossy(&out.stderr));
            // LLD keeps nonzero placeholder immediates distinct during ICF;
            // Bald masks both fields that relocation application overwrites.
            if personality == "ld.lld" {
                assert_eq!(sym_addr(&image, "f"), sym_addr(&image, "g"));
            }
            assert_ne!(sym_addr(&image, "f"), sym_addr(&image, "tail"));
            for site in ["f", "g", "tail"] {
                let (place, first, second) = words(&image, site);
                assert_eq!(call30_target(place, first, second, bits), sym_addr(&image, "callee"));
            }
        }
    }
}

#[test]
fn call30_imports_target_the_plt_entry_in_both_personalities() {
    use bald_test_support_base::elf_tools::readelf_stdout;
    if llc().is_none() {
        eprintln!("skipping: no LLVM 23 llc with the LoongArch backend");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for bits in [32, 64] {
        let provider =
            assemble(dir.path(), bits, "provider", ".text\n.globl callee\n.type callee,@function\ncallee:\nret\n");
        let (library, out) =
            link_object(dir.path(), "reference", &provider, "libcallee.so", &["-shared", "-soname", "libcallee.so"]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let caller = assemble(
            dir.path(),
            bits,
            "caller",
            ".text\n.globl _start\n_start:\n.reloc ., R_LARCH_CALL30, callee\n.word 0x1c000001\n.word 0x4c000021\n",
        );
        for personality in ["reference", "ld.lld", "ld"] {
            let image = dir.path().join("import.elf");
            let out = Command::new(linker(dir.path(), personality))
                .env("BALD_CACHE", "0")
                .args(["--no-relax", "--no-as-needed"])
                .arg(&caller)
                .arg(&library)
                .arg("-o")
                .arg(&image)
                .output()
                .unwrap();
            assert!(out.status.success(), "{bits} {personality}: {}", String::from_utf8_lossy(&out.stderr));
            let sections = readelf_stdout(&["-SW"], &image);
            let plt = sections
                .lines()
                .find_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    fields
                        .iter()
                        .position(|name| *name == ".plt")
                        .map(|at| u64::from_str_radix(fields[at + 2], 16).unwrap())
                })
                .expect("an imported call needs a PLT");
            let (place, first, second) = words(&image, "_start");
            assert_eq!(call30_target(place, first, second, bits), plt + 32);
            let relocs = readelf_stdout(&["-rW"], &image);
            assert!(
                relocs.lines().any(|line| line.contains("R_LARCH_JUMP_SLOT") && line.contains("callee")),
                "{relocs}"
            );
        }
    }
}

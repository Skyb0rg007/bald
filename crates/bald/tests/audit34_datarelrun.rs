#![cfg(target_os = "linux")]
//! Round-34 DATARELRUN (round 16, strict criteria): pointer words in data,
//! read-only data, TLS images, init arrays and custom sections, linked by bald
//! in both personalities and by GNU ld 2.44 / LLD 23 and run, each word checked
//! against the address of its target taken independently at run time.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-datarelrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding `ld.lld` (or `ld`) naming bald, for `gcc -B`.
fn driver_dir(dir: &Path, name: &str) -> PathBuf {
    let bin = dir.join(format!("bin-{name}"));
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

fn run(cmd: &mut Command, what: &str) -> Output {
    let out = cmd.env("BALD_CACHE", "0").output().unwrap();
    assert!(
        out.status.success(),
        "{what} failed (status {:?}):\n{}{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr).lines().take(8).collect::<Vec<_>>().join("\n")
    );
    out
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// Severity: wrong-output (run time; category A).
/// Reference: LLD 23 (and GNU ld 2.44, and bald's GNU personality): in a PIE
/// linked with `-z notext`, an absolute pointer word in a read-only section
/// (`.rodata`, from a `-fno-pic` object's `void *const tab[] = { l_data,
/// (void *)l_func }`) that names a shared library's symbol keeps a dynamic
/// relocation (LLD: symbolic `R_X86_64_64 l_data`) even when the symbol has a
/// copy relocation (here because `gcc -fPIE` code reads `l_data` PC-relatively)
/// or a canonical PLT entry (here because of a PC-relative data word
/// `.8byte l_func - .`). The loader then writes the run-time address into the
/// word, and `tab[0] == l_data`, `tab[1] == l_func` hold.
/// Repro: as below; bald as `ld.lld -pie -z notext` writes no dynamic
/// relocation at all for the two read-only words (the copy-relocated word in
/// writable `.data` does get `R_X86_64_RELATIVE`), so they keep the
/// link-time addresses (e.g. `0x4070` instead of `0x55..4070`): the program
/// prints `BAD BAD`, and calling through `tab[1]` would jump to an unmapped
/// address. The same happens in ld.lld mode on AArch64, s390x and ARM (seen
/// under qemu-user); ppc64le, RISC-V, LoongArch and i386 keep the record.
/// Offending code: `crates/bald-layout-dyn/src/lib.rs` calls
/// `bald_layout_dyn_inputs::sizes::readonly_imports` (`crates/bald-layout-dyn-inputs/src/sizes.rs`)
/// for every ld.lld-mode PIE with copies or canonical PLT entries; it drops
/// the read-only sites naming such symbols ("LLD resolves a PIE's read-only
/// words ... at link time"), which is LLD's `-z text` behaviour only. Under
/// `-z notext` LLD keeps the record. Likely fix: also require
/// `opts.output.text` there. Introduced by 5859016e5e.
#[test]
fn lld_pie_notext_readonly_word_naming_a_copied_import_is_relocated() {
    if !have("gcc") || !have("as") {
        println!("skipping: gcc/as not available");
        return;
    }
    let dir = scratch("notext-copy");
    write(&dir, "lib.c", "int l_data[4] = {1, 2, 3, 4};\nint l_func(void) { return 51; }\n");
    write(
        &dir,
        "main.c",
        r#"#include <stdio.h>
extern int l_data[];
int l_func(void);
extern void *const tab[2];
int main(void) {
  int d = tab[0] == (void *)l_data, f = tab[1] == (void *)l_func;
  printf("%s %s\n", d ? "OK" : "BAD", f ? "OK" : "BAD");
  if (f) printf("call %d\n", ((int (*)(void))tab[1])());
  return !(d && f);
}
"#,
    );
    write(&dir, "tab.c", "extern int l_data[];\nint l_func(void);\nvoid *const tab[2] = { l_data, (void *)l_func };\n");
    write(&dir, "pc.s", ".data\n.globl pc_func\npc_func: .8byte l_func - .\n.section .note.GNU-stack,\"\",@progbits\n");
    let bin = driver_dir(&dir, "ld.lld");
    let b = format!("-B{}", bin.display());
    run(Command::new("gcc").current_dir(&dir).args(["-O1", "-fPIC", "-c", "lib.c"]), "cc lib");
    run(Command::new("gcc").current_dir(&dir).args(["-O1", "-fPIE", "-c", "main.c"]), "cc main");
    run(Command::new("gcc").current_dir(&dir).args(["-O1", "-fno-pic", "-c", "tab.c"]), "cc tab");
    run(Command::new("as").current_dir(&dir).args(["pc.s", "-o", "pc.o"]), "as");
    run(
        Command::new("gcc").current_dir(&dir).args([b.as_str(), "-fuse-ld=lld", "-shared", "-o", "libx.so", "lib.o"]),
        "link lib",
    );
    for (name, flavor, extra) in [
        ("plain", "ld.lld", &[][..]),
        ("relr", "ld.lld", &["-Wl,-z,pack-relative-relocs"][..]),
        ("applied", "ld.lld", &["-Wl,--apply-dynamic-relocs"][..]),
    ] {
        let driver = driver_dir(&dir, flavor);
        let mut command = Command::new("gcc");
        command.current_dir(&dir).arg(format!("-B{}", driver.display()));
        if flavor == "ld.lld" {
            command.arg("-fuse-ld=lld");
        }
        command.args(["-pie", "-Wl,-z,notext", "-o", name, "main.o", "tab.o", "pc.o", "libx.so"]);
        command.args(extra);
        run(&mut command, &format!("link {name} pie"));
        let out = Command::new(dir.join(name)).env("LD_LIBRARY_PATH", &dir).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.starts_with("OK OK") && stdout.contains("call 51"),
            "{name}: read-only pointer words in a -z notext PIE hold the wrong addresses \
             (LLD 23: `OK OK` / `call 51`): {stdout}{:?}",
            out.status
        );
    }
}

fn llvm_mc(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = write(dir, &format!("{name}.s"), source);
    let obj = dir.join(format!("{name}.o"));
    run(
        Command::new("llvm-mc").arg(format!("--triple={triple}")).arg("--filetype=obj").arg(&src).arg("-o").arg(&obj),
        "llvm-mc",
    );
    obj
}

/// Severity: rejection (category D, valid link refused).
/// Reference: GNU ld 2.44 (`powerpc64le-linux-gnu-ld`, also big-endian ELFv1
/// `powerpc64-linux-gnu-ld`) links a shared library under `-z notext` whose
/// read-only section holds a PC-relative word (`.quad g_data - .`,
/// `R_PPC64_REL64`; `.long g_data - .`, `R_PPC64_REL32`) naming a
/// preemptible export: it writes dynamic `R_PPC64_REL64`/`R_PPC64_REL32`
/// records (text relocations), exactly as for the same words in writable
/// data, and glibc's ppc64 loader applies them (a program using such a
/// library ran correctly under qemu-ppc64le/qemu-ppc64 with glibc 2.39: every
/// PC-relative word equalled the target's address minus its own).
/// Repro: as below. bald as `ld` links the writable-data form (it keeps the
/// dynamic record there, as GNU ld) but refuses the read-only one with "R_PPC64_REL64
/// against `g_data` cannot bind to a preemptible symbol in a shared library;
/// recompile with -fPIC", although `-z notext` permits the text relocation.
/// Offending code: `crates/bald-reloc-scan-ppc64/src/lib.rs`, the GNU-mode
/// `R_PPC64_REL32 | R_PPC64_REL64` loader-word arm, gated on `SHF_WRITE`
/// without considering `-z notext` (`ScanCommonInputs::notext_words`); the
/// site then falls through to `pc_relative_dso`'s refusal.
#[test]
fn gnu_ppc64_shared_notext_readonly_pc_relative_word_to_a_preemptible_symbol_links() {
    if !have("llvm-mc") || !have("readelf") {
        println!("skipping: llvm-mc/readelf not available");
        return;
    }
    let dir = scratch("ppc64-notext-rel64");
    for (triple, abi) in [("powerpc64le-linux-gnu", 2), ("powerpc64-linux-gnu", 2), ("powerpc64-linux-gnu", 1)] {
        let data = llvm_mc(
            &dir,
            triple,
            "data",
            &format!(
                ".abiversion {abi}\n.data\n.globl g_data\n.type g_data,@object\n.size g_data,8\ng_data: .quad 7\n"
            ),
        );
        let words = llvm_mc(
            &dir,
            triple,
            "words",
            &format!(
                ".abiversion {abi}\n.section .rodata,\"a\",@progbits\n.p2align 3\n.globl w\n.type w,@object\n.size w,12\nw: .quad g_data - .\n.long g_data - .\n"
            ),
        );
        let bin = driver_dir(&dir, "ld");
        run(
            Command::new(bin.join("ld"))
                .current_dir(&dir)
                .args(["-shared", "-z", "notext", "-soname", "libw.so", "-o", "libw.so"])
                .arg(&words)
                .arg(&data),
            "GNU ppc64 read-only PC-relative words",
        );
        let image = dir.join("libw.so");
        let relocs = run(Command::new("readelf").args(["-rW"]).arg(&image), "readelf");
        let relocs = String::from_utf8_lossy(&relocs.stdout);
        assert!(
            relocs.lines().any(|l| l.contains("R_PPC64_REL64") && l.contains("g_data"))
                && relocs.lines().any(|l| l.contains("R_PPC64_REL32") && l.contains("g_data")),
            "{triple} ABI{abi}: expected dynamic REL64/REL32 records against g_data:\n{relocs}"
        );
        let dynamic = run(Command::new("readelf").args(["-dW"]).arg(&image), "dynamic tags");
        assert!(String::from_utf8_lossy(&dynamic.stdout).contains("TEXTREL"));
        if triple == "powerpc64le-linux-gnu" {
            ppc64_pc_relative_runtime(&dir, &bin, &image);
            let lld = driver_dir(&dir, "ld.lld");
            let out = Command::new(lld.join("ld.lld"))
                .current_dir(&dir)
                .env("BALD_CACHE", "0")
                .args(["-shared", "-z", "notext", "-o", "lld.so"])
                .arg(&words)
                .arg(&data)
                .output()
                .unwrap();
            assert!(!out.status.success(), "ld.lld must keep refusing preemptible PC-relative words");
        }
    }
}

fn ppc64_pc_relative_runtime(dir: &Path, bin: &Path, image: &Path) {
    let sysroot = std::env::var_os("BALD_A34_SYSROOT_PPC64LE")
        .map_or_else(|| PathBuf::from("/usr/powerpc64le-linux-gnu"), PathBuf::from);
    if !sysroot.join("lib64/ld64.so.2").exists() || !have("qemu-ppc64le-static") || !have("clang") {
        println!("not run: ppc64le loader, qemu or clang missing (dynamic records checked)");
        return;
    }
    write(
        dir,
        "check.c",
        r#"extern long g_data;
extern char w[];
void check(void) {
  long d64 = (unsigned long)&g_data - (unsigned long)w;
  int d32 = (unsigned long)&g_data - (unsigned long)(w + 8);
  register long code __asm__("r3") = *(long *)w == d64 && *(int *)(w + 8) == d32 && g_data == 7 ? 42 : 1;
  register long call __asm__("r0") = 1;
  __asm__ volatile ("sc" : : "r"(call), "r"(code) : "memory");
  __builtin_unreachable();
}
"#,
    );
    run(
        Command::new("clang").current_dir(dir).args([
            "--target=powerpc64le-linux-gnu",
            "-O1",
            "-fPIC",
            "-ffreestanding",
            "-fno-stack-protector",
            "-c",
            "check.c",
            "-o",
            "check.o",
        ]),
        "compile runtime check",
    );
    let start = llvm_mc(
        dir,
        "powerpc64le-linux-gnu",
        "start",
        ".abiversion 2\n.text\n.globl _start\n_start:\n bl 1f\n1: mflr 12\n addis 12,12,(check-1b)@ha\n addi 12,12,(check-1b)@l\n mtctr 12\n bctr\n",
    );
    run(
        Command::new(bin.join("ld"))
            .current_dir(dir)
            .args(["-dynamic-linker", "/lib64/ld64.so.2", "check.o"])
            .arg(&start)
            .arg(image)
            .args(["-o", "check"]),
        "link runtime check",
    );
    let out = Command::new("qemu-ppc64le-static")
        .arg("-L")
        .arg(&sysroot)
        .env("LD_LIBRARY_PATH", dir)
        .arg(dir.join("check"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(42), "{}", String::from_utf8_lossy(&out.stderr));
}

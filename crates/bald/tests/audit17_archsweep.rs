#![cfg(target_os = "linux")]
//! Round-17 sweep of the architecture-specific repairs (ARM execute-only
//! thunk names, LoongArch CALL30, ppc64 writable PC-relative words) and
//! their neighbours: LoongArch32 TLS descriptors, ARM position-independent
//! thunk names, and PC-relative data words naming a shared library's symbol
//! on ppc64 and s390x executables.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::cross::{Cross, Ld};
use bald_test_support_lld::{Flavor, reference_lld_dir, reference_lld_path};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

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

/// LA32 startup code reaching a thread-local through a TLS descriptor
/// (`la.tls.desc`, the sequence LLVM 23 emits for every thread-local access
/// in `-fPIC -mtls-dialect=desc` LA32 code). Its TP offset is 8; `$tp` is
/// zero, so the exit status is 8 + 34 once the descriptor resolves.
const LA32_DESC: &str = r#"target triple = "loongarch32-unknown-elf"
module asm ".section .tbss,\22awT\22,@nobits"
module asm ".p2align 2"
module asm "pad: .space 8"
module asm "tv: .space 4"
module asm ".text"
module asm ".globl _start"
module asm "_start:"
module asm "  move $tp, $zero"
module asm "  la.tls.desc $a0, tv"
module asm "  addi.w $a0, $a0, 34"
module asm "  li.w $a7, 93"
module asm "  syscall 0"
"#;

/// Severity: rejection. Input: compiler-generated (LLVM 23 LoongArch32
/// code with TLS descriptors: `llc -relocation-model=pic -enable-tlsdesc`
/// for any `__thread` access, the same relocations `la.tls.desc` gives).
///
/// On LA32 LLVM 23 builds a descriptor call from `pcaddu12i` + `addi.w`,
/// relocated by `R_LARCH_TLS_DESC_PCADD_HI20` (138) and
/// `R_LARCH_TLS_DESC_PCADD_LO12` (139, naming the `pcaddu12i`'s label), then
/// `TLS_DESC_LD`/`TLS_DESC_CALL`. LLD 23 links it — relaxing an
/// executable's sequence to local-exec — and the program exits 42. bald
/// refuses the object in both personalities ("an unknown LoongArch
/// relocation is not supported"): `bald-elf-loongarch` stops at
/// `R_LARCH_TLS_GD_PCADD_LO12` (137), so no LA32 code using TLS descriptors
/// links, executable or shared library. The CALL30 repair (e716f0610) added
/// type 127 but left the descriptor pair of the same PCADD family out.
/// Likely in crates/bald-elf-loongarch, bald-reloc-scan-loongarch64 and
/// bald-output-apply-loongarch64.
#[test]
fn la32_tls_descriptor_pcadd_relocations_link() {
    let Some(llc) = llc() else {
        eprintln!("skipping: no LLVM 23 llc with the LoongArch backend");
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("desc.ll"), LA32_DESC).expect("write IR");
    let mut failures = Vec::new();
    for (attr, extra) in [("+relax", None), ("-relax", Some("--no-relax"))] {
        let obj = dir.path().join(format!("desc{attr}.o"));
        let st = Command::new(&llc)
            .args(["-filetype=obj", &format!("-mattr={attr}")])
            .arg(dir.path().join("desc.ll"))
            .arg("-o")
            .arg(&obj)
            .status()
            .expect("run llc");
        assert!(st.success(), "llc failed");
        let reference = dir.path().join(format!("ref{attr}"));
        let mut cmd = Command::new(reference_lld_path(Flavor::LdLld));
        cmd.arg(&obj).arg("-o").arg(&reference).args(extra);
        assert!(cmd.status().expect("run LLD").success(), "LLD 23 links the object");
        let mut shared = Command::new(reference_lld_path(Flavor::LdLld));
        shared.arg("-shared").arg(&obj).arg("-o").arg(dir.path().join(format!("ref{attr}.so"))).args(extra);
        assert!(shared.status().expect("run LLD").success(), "LLD 23 links the object into a shared library");
        let run = run_la32(&reference);
        if run.is_some() {
            assert_eq!(run, Some(42), "LLD's program runs");
        }
        for (personality, kind) in [("ld.lld", None), ("ld.lld", Some("-shared")), ("ld", None)] {
            let image = dir.path().join(format!("{personality}{attr}{}", kind.unwrap_or("")));
            let out = Command::new(bald_as(dir.path(), personality))
                .env("BALD_CACHE", "0")
                .arg(&obj)
                .args(kind)
                .arg("-o")
                .arg(&image)
                .args(extra)
                .output()
                .expect("run bald");
            if !out.status.success() {
                failures.push(format!(
                    "{personality} {attr} {kind:?}: refused: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
                continue;
            }
            if kind.is_none() && run.is_some() && run_la32(&image) != Some(42) {
                failures.push(format!("{personality} {attr}: the program does not exit 42"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "LLD 23 links LA32 TLS descriptors (R_LARCH_TLS_DESC_PCADD_*):\n{}",
        failures.join("\n")
    );
}

/// Severity: wrong-output. Input: compiler-generated (clang
/// `--target=thumbv7m-none-eabi -fPIC` Cortex-M code, linked `-pie`,
/// `-shared` or with `--pic-veneer`, calling a function 64 MiB away — the
/// position-independent firmware/app layouts of Cortex-M loaders).
///
/// LLD 23 names its position-independent ARMv7 long thunks
/// `__ThumbV7PILongThunk_<target>` and `__ARMV7PILongThunk_<target>`
/// (capital `V`, unlike the ABS forms `__Thumbv7ABSLongThunk_`). bald's
/// ld.lld personality builds the very same `movw`/`movt`/`add ip, pc`/`bx ip`
/// thunk at the same address but names it `__Thumbv7PILongThunk_<target>`
/// (`lld_prefix` in crates/bald-arm-mapping/src/thunks.rs spells both PI
/// prefixes with a lower-case `v`), so `.symtab`, `nm`, gdb backtraces and
/// map consumers see a symbol LLD never writes. The execute-only repair
/// (e716f0610) fixed only the `__Thumbv6MABSXOLongThunk_` name next to it.
#[test]
fn lld_armv7_position_independent_thunks_are_named_like_lld() {
    if !have("clang") || !have("readelf") {
        eprintln!("skipping: needs clang and readelf");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    std::fs::write(dir.join("near.c"), "int far_a(int);\nvoid _start(void) { far_a(1); for (;;); }\n").unwrap();
    std::fs::write(dir.join("far.c"), "int far_a(int x) { return x + 1; }\n").unwrap();
    for name in ["near", "far"] {
        let st = Command::new("clang")
            .args(["--target=thumbv7m-none-eabi", "-O1", "-fPIC", "-c"])
            .arg(dir.join(format!("{name}.c")))
            .arg("-o")
            .arg(dir.join(format!("{name}.o")))
            .status()
            .expect("run clang");
        assert!(st.success(), "clang failed");
    }
    std::fs::write(
        dir.join("m.lds"),
        "ENTRY(_start)\nSECTIONS { .text 0x10000 : { near.o(.text*) } .far 0x4000000 : { far.o(.text*) } .data : { *(.data*) } }\n",
    )
    .unwrap();
    let thunks = |linker: &Path, option: &str| -> Vec<String> {
        let out = dir.join("out");
        let st = Command::new(linker)
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .args([option, "-T", "m.lds", "near.o", "far.o", "-o"])
            .arg(&out)
            .output()
            .expect("run linker");
        assert!(st.status.success(), "{} {option}: {}", linker.display(), String::from_utf8_lossy(&st.stderr));
        let syms = Command::new("readelf").arg("-sW").arg(&out).output().expect("readelf");
        let mut names: Vec<String> = String::from_utf8_lossy(&syms.stdout)
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                (f.len() >= 8 && f[7].contains("Thunk_")).then(|| format!("{} {}", f[1], f[7]))
            })
            .collect();
        names.sort();
        names
    };
    let lld = reference_lld_path(Flavor::LdLld);
    let bald = bald_as(dir, "ld.lld");
    let mut problems = Vec::new();
    for option in ["-pie", "--pic-veneer", "-shared"] {
        let reference = thunks(&lld, option);
        assert!(
            !reference.is_empty() && reference.iter().all(|t| t.contains("__ThumbV7PILongThunk_far_a")),
            "reference LLD control {option}: {reference:?}"
        );
        let ours = thunks(&bald, option);
        if ours != reference {
            problems.push(format!("{option}: LLD {reference:?}, bald {ours:?}"));
        }
    }
    assert!(problems.is_empty(), "thunk symbols (address name) differ from LLD 23:\n{}", problems.join("\n"));
}

const SHARED_FN: &str = "int ext_fn(void) { return 7; }\nint ext_obj[16] = {9};\n";

/// Self-relative words naming a shared library's function, in `.rodata` and
/// in `.data`, decoded and called at run time; the last field says the
/// decoded address is the function's canonical address.
const USE_REL_FN: &str = r#"
#include <stdio.h>
extern const long rel_ro, rel_rw;
__asm__(".section .rodata\n.p2align 3\nrel_ro: .quad ext_fn - .\n"
        ".section .data\n.p2align 3\nrel_rw: .quad ext_fn - .\n.text\n");
int ext_fn(void);
static int (*dec(const long *p))(void) { return (int (*)(void))((unsigned long)p + (unsigned long)*p); }
int main(void) { printf("%d %d %d\n", dec(&rel_ro)(), dec(&rel_rw)(), dec(&rel_ro) == ext_fn); return 0; }
"#;

/// The linker selection for a `Cross` driver run: `-B` for the reference
/// LLD directory or bald's `ld.lld` symlink when `lld`.
fn cross_link(cross: &Cross, ld: Ld, lld: bool, args: &[&str]) -> std::process::Output {
    let mut all: Vec<String> = Vec::new();
    if lld {
        if ld == Ld::Bald {
            bald_as(&cross.path("bdir"), "ld.lld");
        } else {
            all.push(format!("-B{}", reference_lld_dir().display()));
        }
        all.push("-fuse-ld=lld".to_string());
    }
    all.extend(args.iter().map(|a| a.to_string()));
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    cross.driver("gcc", ld, &refs)
}

/// Severity: rejection. Input: realistic-asm (a table of self-relative
/// pointers to functions — hand-written dispatch tables, relative-pointer
/// metadata — in a position-dependent ppc64le executable; found by
/// relocation fuzzing).
///
/// GNU ld (powerpc64le-linux-gnu-ld 2.42) and LLD 23 both link a
/// `R_PPC64_REL64` word in `.rodata` or `.data` naming a shared library's
/// function in a `-no-pie` executable: they give the function a canonical
/// address (a global entry stub / canonical PLT entry, `st_value` set on the
/// undefined `.dynsym` entry) and resolve the word against it, so the
/// program prints `7 7 1`. GNU ld also links the `.rodata` word in a `-pie`.
/// bald refuses all of these in both personalities ("R_PPC64_REL64 against
/// `ext_fn`, which a shared library defines, cannot be resolved at link time;
/// recompile with -fPIC"): `crates/bald-reloc-scan-ppc64` (`if shared ||
/// function { return Err(...) }` in the address-form arm) never makes a
/// canonical entry for a PC-relative word, although it does for the
/// `R_PPC64_ADDR64` word. aarch64, s390x, riscv64 and x86-64 link the same
/// table. The round-16 repair (53461258b) covered only writable words in
/// GNU-mode PIC output.
#[test]
fn ppc64_pc_relative_words_to_a_shared_library_function_link_in_executables() {
    let Some(mut cross) = Cross::glibc(
        "powerpc64le-linux-gnu-",
        &["qemu-ppc64le-static", "qemu-ppc64le"],
        "/usr/powerpc64le-linux-gnu",
        false,
        "skipping: no powerpc64le-linux-gnu toolchain",
    ) else {
        return;
    };
    cross.env.push(("BALD_CACHE", "0".to_string()));
    cross.write("f.c", SHARED_FN);
    cross.write("use.c", USE_REL_FN);
    cross.gnu(&["-shared", "-fPIC", "-O1", "f.c", "-o", "libf.so"]);
    cross.gnu(&["-O1", "-fno-pic", "-c", "use.c", "-o", "use.o"]);
    cross.gnu(&["-O1", "-fPIE", "-c", "use.c", "-o", "usep.o"]);
    let rpath = format!("-Wl,-rpath,{}", cross.path(".").display());
    let mut failures = Vec::new();
    // (lld personality, output kind, object)
    for (lld, kind, obj) in [(false, "-no-pie", "use.o"), (true, "-no-pie", "use.o"), (false, "-pie", "usep.o")] {
        let mut results = Vec::new();
        for ld in [Ld::Gnu, Ld::Bald] {
            let exe = format!("{ld:?}-{lld}{kind}");
            let out = cross_link(&cross, ld, lld, &[kind, obj, "-L.", "-lf", &rpath, "-o", &exe]);
            if !out.status.success() {
                results.push(Err(String::from_utf8_lossy(&out.stderr).trim().to_string()));
                continue;
            }
            results.push(Ok(cross.run(&exe, &[])));
        }
        match &results[0] {
            Ok((out, Some(0))) if out == "7 7 1\n" => {}
            other => {
                eprintln!("reference ({} {kind}) did not print 7 7 1: {other:?}", if lld { "LLD" } else { "GNU ld" });
                continue;
            }
        }
        if results[1] != results[0] {
            failures.push(format!("{} {kind}: {:?}", if lld { "ld.lld" } else { "GNU" }, results[1]));
        }
    }
    assert!(failures.is_empty(), "the references link and run these REL64 words (7 7 1):\n{}", failures.join("\n"));
}

/// Self-relative words in `.rodata` naming a shared library's variable and
/// function, decoded at run time.
const USE_REL_RO: &str = r#"
#include <stdio.h>
extern const long rel_obj, rel_fn;
extern int ext_obj[];
int ext_fn(void);
__asm__(".section .rodata\n.p2align 3\nrel_obj: .quad ext_obj+3 - .\nrel_fn: .quad ext_fn - .\n.text\n");
int main(void) {
  const char *p = (const char *)&rel_obj + rel_obj - 3;
  int (*f)(void) = (int (*)(void))((const char *)&rel_fn + rel_fn);
  printf("%d %d %d %d\n", *(const int *)p, p == (const char *)ext_obj, f(), f == ext_fn);
  return 0;
}
"#;

/// Severity: rejection. Input: realistic-asm (self-relative pointers in
/// `.rodata` to a shared library's variable and function in an s390x PIE,
/// as relative-pointer tables in hand-written assembly use; found by
/// relocation fuzzing).
///
/// LLD 23 links an `R_390_PC64` word in read-only data naming a shared
/// library's symbol in a `-pie`: the variable gets a copy relocation and the
/// function a canonical PLT entry, both in the executable, and the word is
/// resolved against them at link time (the program prints `9 1 7 1`).
/// bald's ld.lld personality asks for a dynamic `R_390_PC64` instead
/// (`R_390_PC64 if pic && ... => out.loader_word` in
/// crates/bald-reloc-scan-s390x), which cannot be written to read-only data,
/// and refuses the link ("relocation R_390_PC64 cannot be used against symbol
/// `ext_obj' in read-only section; recompile with -fPIC, or pass -z notext").
/// The same table links in bald's ld.lld mode on x86-64, aarch64 and ppc64,
/// and in its GNU mode on s390x.
#[test]
fn s390x_lld_pie_read_only_pc64_words_to_shared_library_symbols_link() {
    let Some(mut cross) = Cross::glibc(
        "s390x-linux-gnu-",
        &["qemu-s390x-static", "qemu-s390x"],
        "/usr/s390x-linux-gnu",
        false,
        "skipping: no s390x-linux-gnu toolchain",
    ) else {
        return;
    };
    cross.env.push(("BALD_CACHE", "0".to_string()));
    cross.write("f.c", SHARED_FN);
    cross.write("use.c", USE_REL_RO);
    cross.gnu(&["-shared", "-fPIC", "-O1", "f.c", "-o", "libf.so"]);
    cross.gnu(&["-O1", "-fPIE", "-c", "use.c", "-o", "use.o"]);
    let rpath = format!("-Wl,-rpath,{}", cross.path(".").display());
    let mut results = Vec::new();
    for ld in [Ld::Gnu, Ld::Bald] {
        let exe = format!("{ld:?}-pie");
        let out = cross_link(&cross, ld, true, &["-pie", "use.o", "-L.", "-lf", &rpath, "-o", &exe]);
        if !out.status.success() {
            results.push(Err(String::from_utf8_lossy(&out.stderr).trim().to_string()));
            continue;
        }
        results.push(Ok(cross.run(&exe, &[])));
    }
    match &results[0] {
        Ok((out, Some(0))) if out == "9 1 7 1\n" => {}
        other => {
            eprintln!("skipping: the LLD-linked PIE did not print 9 1 7 1: {other:?}");
            return;
        }
    }
    assert_eq!(results[1], results[0], "bald ld.lld vs LLD 23 (s390x -pie, read-only R_390_PC64 words)");
}

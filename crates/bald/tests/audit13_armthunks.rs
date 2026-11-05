#![cfg(target_os = "linux")]
//! Round-13 audit of AArch64 and ARM range-extension thunks: their code in
//! execute-only (purecode) output and their `.symtab` names, in both
//! personalities, against aarch64-linux-gnu-ld 2.44 and LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_lld::{Flavor, reference_lld_path};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write input");
    path
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn link(linker: &Path, args: &[&str], what: &str) {
    run_ok(Command::new(linker).env("BALD_CACHE", "0").args(args), what);
}

/// `(value, size, type, name)` of every `.symtab` entry, from `readelf -sW`.
fn symbols(file: &Path) -> Vec<(u64, u64, String, String)> {
    let out = run_ok(Command::new("readelf").arg("-sW").arg(file), "readelf -sW");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 8 || !parts[0].ends_with(':') {
                return None;
            }
            let value = u64::from_str_radix(parts[1], 16).ok()?;
            let size = parts[2].parse().ok()?;
            Some((value, size, parts[3].to_string(), parts[7].to_string()))
        })
        .collect()
}

/// An execute-only AArch64 caller, as LLVM 21+ writes it for
/// `-mexecute-only` (`SHF_AARCH64_PURECODE`, flags `AXp`), calling a function
/// in a code region more than 4 GiB away.
const XO_CALLER: &str = "\t.section .text,\"0x20000006\",%progbits
\t.globl _start
\t.type _start,%function
_start:
\tbl far
\tmov x8, #93
\tsvc #0
\t.section .far,\"0x20000006\",%progbits
\t.globl far
\t.type far,%function
far:
\tmov x0, #0
\tret
";

/// Severity: runtime. Input: realistic-asm.
///
/// An execute-only AArch64 output may not load data from its code: LLD 23
/// marks a purecode `.text` execute-only (a PT_LOAD with only `PF_X`) and
/// builds every range thunk in it as `__AArch64AbsXOLongThunk_<target>`
/// (`movz`/`movk` x16 and `br x16`, no literal, no `$d`). bald's ld.lld
/// personality also writes the execute-only PT_LOAD, but for a target beyond
/// ADRP's ±4 GiB it uses its literal thunk (`ldr x16, <literal>; adr; add;
/// br` plus an 8-byte offset under `$d`), so the first far call reads its
/// own execute-only page: a permission fault on cores and kernels that
/// enforce execute-only mappings. The input is what clang 21+'s
/// `-mexecute-only` writes (here assembled with the same section flags) for
/// firmware whose second code region sits above 4 GiB.
#[test]
fn aarch64_execute_only_thunk_beyond_4gib_reads_no_literal() {
    if !have("aarch64-linux-gnu-as") || !have("aarch64-linux-gnu-objdump") || !have("readelf") {
        eprintln!("skipping: needs aarch64-linux-gnu-as, aarch64-linux-gnu-objdump and readelf");
        return;
    }
    let lld = reference_lld_path(Flavor::LdLld);
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let src = write(dir, "xo.s", XO_CALLER);
    let obj = dir.join("xo.o");
    run_ok(Command::new("aarch64-linux-gnu-as").arg(&src).arg("-o").arg(&obj), "aarch64-linux-gnu-as");
    let script = write(
        dir,
        "xo.lds",
        "ENTRY(_start)\nSECTIONS { .text 0x10000 : { *(.text) } .far 0x200000000 : { *(.far) } }\n",
    );
    let mut problems = Vec::new();
    for (name, linker) in [("lld", lld), ("bald", bald_as(dir, "ld.lld"))] {
        let out = dir.join(format!("{name}.out"));
        let args = [obj.to_str().unwrap(), "-T", script.to_str().unwrap(), "-o", out.to_str().unwrap()];
        link(&linker, &args, name);
        let syms = symbols(&out);
        let Some(&(thunk, size, _, ref thunk_name)) =
            syms.iter().find(|(_, _, kind, name)| kind == "FUNC" && name.contains("Thunk_far"))
        else {
            problems.push(format!("{name}: no thunk to `far`"));
            continue;
        };
        let dump = run_ok(
            Command::new("aarch64-linux-gnu-objdump").args([
                "-d",
                &format!("--start-address={thunk:#x}"),
                &format!("--stop-address={:#x}", thunk + size),
                out.to_str().unwrap(),
            ]),
            "objdump",
        );
        let text = String::from_utf8_lossy(&dump.stdout);
        let literal = text.lines().any(|line| line.contains("\tldr\t") && !line.contains('['));
        let data = syms.iter().any(|(value, _, _, sym)| sym == "$d" && (thunk..thunk + size).contains(value));
        if literal || data {
            problems.push(format!("{name}: `{thunk_name}` loads a literal from execute-only code:\n{text}"));
        }
        std::fs::remove_file(&out).ok();
    }
    assert!(
        problems.is_empty(),
        "LLD 23 builds `__AArch64AbsXOLongThunk_far` (movz/movk, no literal):\n{}",
        problems.join("\n")
    );
}

/// The Cortex-M0 program: code in flash calling functions placed in RAM
/// (`.ramfunc`), as vendor SDKs do for flash-programming routines.
const M0_RAMFUNC: &str = "\
static int __attribute__((noinline, section(\".ramfunc.l\"))) lram(int x) { return x * 3; }
int __attribute__((noinline, section(\".ramfunc\"))) gram(int x) { return lram(x) + 1; }
int g;
int main(void) { g = gram(2) + lram(1); return g; }
void _start(void) { main(); for (;;) ; }
";

/// Severity: wrong-output. Input: compiler-generated.
///
/// LLD 23 names an ARMv6-M range thunk built for execute-only code (the
/// `movs`/`lsls`/`adds` address build, no literal pool) after its kind,
/// `__Thumbv6MABSXOLongThunk_<target>`, distinct from the literal-pool
/// `__Thumbv6MABSLongThunk_<target>`. bald's ld.lld personality builds the
/// same execute-only sequence but names it `__Thumbv6MABSLongThunk_<target>`
/// (`lld_prefix` maps `ThumbV6mPure` to the literal thunk's name), so
/// `.symtab`, `nm`, gdb backtraces and map-file consumers see a thunk kind
/// the image does not contain. Found with clang `-mexecute-only` Cortex-M0
/// code calling `.ramfunc` routines placed in SRAM 32 MiB from flash.
#[test]
fn lld_armv6m_execute_only_thunks_are_named_xo() {
    if !have("clang") || !have("readelf") {
        eprintln!("skipping: needs clang and readelf");
        return;
    }
    let lld = reference_lld_path(Flavor::LdLld);
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let src = write(dir, "m0.c", M0_RAMFUNC);
    let obj = dir.join("m0.o");
    run_ok(
        Command::new("clang")
            .args(["--target=thumbv6m-none-eabi", "-mexecute-only", "-O2", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj),
        "clang -mexecute-only",
    );
    let script = write(
        dir,
        "m0.lds",
        "ENTRY(_start)\nSECTIONS { .text 0x10000 : { *(.text*) } .data : { *(.data*) *(.bss*) } .ramfunc 0x2000000 : { *(.ramfunc*) } }\n",
    );
    let mut names = Vec::new();
    for (name, linker) in [("lld", lld), ("bald", bald_as(dir, "ld.lld"))] {
        let out = dir.join(format!("{name}.out"));
        link(&linker, &[obj.to_str().unwrap(), "-T", script.to_str().unwrap(), "-o", out.to_str().unwrap()], name);
        let mut thunks: Vec<String> =
            symbols(&out).into_iter().map(|(_, _, _, sym)| sym).filter(|sym| sym.contains("Thunk_")).collect();
        thunks.sort();
        names.push((name, thunks));
    }
    assert!(
        names[0].1.iter().all(|name| name.starts_with("__Thumbv6MABSXOLongThunk_")) && !names[0].1.is_empty(),
        "reference LLD control: {:?}",
        names[0]
    );
    assert_eq!(names[1].1, names[0].1, "thunk names (bald vs LLD 23)");
}

/// GCC `-mbranch-protection=standard` code: `lfar` is static and only called
/// directly, so it has no landing pad, and it is placed 256 MiB away.
const BTI_FAR: &str = "\
typedef unsigned long u;
static u __attribute__((noinline, section(\".far\"))) lfar(u x) { return x * 3 + 1; }
u __attribute__((noinline, section(\".far\"))) gfar(u x) { return lfar(x) + 1; }
static long sc(long n, long a) {
  register long x8 asm(\"x8\") = n; register long x0 asm(\"x0\") = a;
  asm volatile(\"svc 0\" : \"+r\"(x0) : \"r\"(x8) : \"memory\"); return x0;
}
__attribute__((noinline)) u near(u x) { return gfar(x) + lfar(x); }
void _start(void) { sc(93, near(2) & 0xff); }
";

/// Severity: wrong-output. Input: compiler-generated.
///
/// When a far call's target lacks a BTI landing pad, both references add a
/// small pad next to it and name it as one: GNU ld 2.44 `__<target>_bti_veneer`
/// (`___bti_veneer` for a static function), LLD 23 `__AArch64BTIThunk_<target>`;
/// the range veneer that reaches the pad is named after the call's target
/// (`___veneer`, `__AArch64AbsLongThunk_`). Neither ever names a thunk by a
/// hexadecimal address. bald (both personalities) records its `bti c; b lfar`
/// pad as one more range veneer to `lfar`, so the pad gets a 16-byte
/// `__lfar_veneer` / `__AArch64ADRPThunk_lfar`, and the real veneer, whose
/// target (the pad) is not a function, falls back to the address:
/// `__0x10000000_veneer` / `__AArch64ADRPThunk_0x10000000`. Backtraces and
/// profiles through such a call show an address-named function, and nothing
/// identifies the pad. Found with BTI-enabled code whose static functions
/// sit beyond `bl` range (large arm64 binaries built with
/// `-mbranch-protection=standard`).
#[test]
fn aarch64_bti_pad_and_its_veneer_are_named_like_the_references() {
    if !have("aarch64-linux-gnu-gcc") || !have("readelf") {
        eprintln!("skipping: needs aarch64-linux-gnu-gcc and readelf");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let src = write(dir, "bti.c", BTI_FAR);
    let obj = dir.join("bti.o");
    run_ok(
        Command::new("aarch64-linux-gnu-gcc")
            .args([
                "-O1",
                "-mbranch-protection=standard",
                "-ffreestanding",
                "-fno-pic",
                "-fno-asynchronous-unwind-tables",
                "-c",
            ])
            .arg(&src)
            .arg("-o")
            .arg(&obj),
        "aarch64-linux-gnu-gcc",
    );
    let script = write(
        dir,
        "bti.lds",
        "ENTRY(_start)\nSECTIONS { .text 0x400000 : { *(.text*) } .far 0x10000000 : { *(.far) } .note.gnu.property : { *(.note.gnu.property) } }\n",
    );
    let mut problems = Vec::new();
    for (personality, pad_name) in [("aarch64-linux-gnu-ld", "_bti_veneer"), ("ld.lld", "__AArch64BTIThunk_")] {
        let out = dir.join(format!("{personality}.out"));
        link(
            &bald_as(dir, personality),
            &[obj.to_str().unwrap(), "-T", script.to_str().unwrap(), "-o", out.to_str().unwrap()],
            personality,
        );
        let syms = symbols(&out);
        let thunks: Vec<&str> = syms
            .iter()
            .filter(|(_, _, kind, name)| kind == "FUNC" && (name.contains("veneer") || name.contains("Thunk_")))
            .map(|(_, _, _, name)| name.as_str())
            .collect();
        if thunks.iter().any(|name| name.contains("0x")) {
            problems.push(format!("{personality}: a thunk is named by an address: {thunks:?}"));
        }
        if !thunks.iter().any(|name| name.contains(pad_name)) {
            problems.push(format!("{personality}: no `{pad_name}` landing pad symbol: {thunks:?}"));
        }
    }
    assert!(
        problems.is_empty(),
        "GNU ld names the pad `___bti_veneer` and LLD `__AArch64BTIThunk_`; neither names a thunk by address:\n{}",
        problems.join("\n")
    );
}

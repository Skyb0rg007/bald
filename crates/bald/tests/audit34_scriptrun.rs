#![cfg(target_os = "linux")]
//! Round-34 audit (round 11, strict criteria) of linker scripts whose
//! symbols and layout the program itself reads (SCRIPTRUN): C programs
//! linked with random-but-valid scripts (full `-T` scripts for static and
//! PIE programs, `INSERT` fragments against the built-in script,
//! "firmware" `MEMORY`/`AT>` images run as static Linux executables), run
//! natively or under qemu-user, and compared with the same objects linked
//! by GNU ld 2.44 and LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-scriptrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding `ld` (GNU personality) and `ld.lld` symlinks to
/// bald, for `gcc -B<dir>` (and `-fuse-ld=lld`).
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["ld", "ld.lld"] {
        let link = bin.join(name);
        if !link.exists() {
            std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
        }
    }
    bin
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Compiles `sources` (name, text) with `cc` and `cflags`, then links the
/// objects through bald (`-B` to the bald symlinks; add `-fuse-ld=lld` for
/// the ld.lld personality) with `args`; returns the link's stderr on failure.
fn cc_link(
    dir: &Path,
    cc: &str,
    cflags: &[&str],
    sources: &[(&str, &str)],
    args: &[&str],
    out: &str,
) -> Result<(), String> {
    let bin = bald_bin(dir);
    let mut objects = Vec::new();
    for (name, text) in sources {
        let src = dir.join(name);
        std::fs::write(&src, text).unwrap();
        let obj = dir.join(format!("{name}.o"));
        let result = Command::new(cc)
            .current_dir(dir)
            .arg("-w")
            .args(cflags)
            .arg("-c")
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(result.status.success(), "{cc} {name}: {}", String::from_utf8_lossy(&result.stderr));
        objects.push(obj);
    }
    let result = Command::new(cc)
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg(format!("-B{}", bin.display()))
        .args(&objects)
        .args(args)
        .arg("-o")
        .arg(dir.join(out))
        .output()
        .unwrap();
    if result.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&result.stderr).into_owned()) }
}

/// [`cc_link`] of one C file with the host gcc at `-O1`.
fn gcc_link(dir: &Path, source: &str, args: &[&str], out: &str) -> Result<(), String> {
    cc_link(dir, "gcc", &["-O1"], &[(&format!("{out}.c"), source)], args, out)
}

/// Runs `image` (under `qemu` with `sysroot` when given) with a 10 s
/// limit; returns (exit code, stdout).
fn run_with(dir: &Path, qemu: Option<(&str, &str)>, image: &str) -> (Option<i32>, String) {
    let mut command = Command::new("timeout");
    command.arg("10");
    if let Some((qemu, sysroot)) = qemu {
        command.args([qemu, "-L", sysroot]);
    }
    let out = command.arg(dir.join(image)).current_dir(dir).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run(dir: &Path, image: &str) -> (Option<i32>, String) {
    run_with(dir, None, image)
}

const STATIC_PROGRAM: &str = r#"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
  char buf[32];
  strcpy(buf, "hello");          /* IFUNC-resolved in static glibc */
  printf("%s %zu\n", buf, strlen(argv[0]) > 0);
  return 0;
}
"#;

/// A minimal static-glibc script: the IRELATIVE records (`.rela.iplt`) and
/// any other `.rela.*` input share one `.rela.dyn` output, with glibc's
/// `__rela_iplt_start`/`__rela_iplt_end` bounds around the IRELATIVE part.
const RELA_DYN_SCRIPT: &str = "ENTRY(_start)
SECTIONS {
  . = 0x400000 + SIZEOF_HEADERS;
  .rela.dyn : { PROVIDE_HIDDEN(__rela_iplt_start = .); *(.rela.iplt) PROVIDE_HIDDEN(__rela_iplt_end = .); *(.rela.*) }
  .text : { *(.text .text.*) }
  .rodata : { *(.rodata .rodata.*) }
  . = ALIGN(0x1000);
  .tdata : { *(.tdata .tdata.*) }
  .tbss : { *(.tbss .tbss.*) }
  .preinit_array : { PROVIDE_HIDDEN(__preinit_array_start = .); KEEP(*(.preinit_array)) PROVIDE_HIDDEN(__preinit_array_end = .); }
  .init_array : { PROVIDE_HIDDEN(__init_array_start = .); KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP(*(.init_array)) PROVIDE_HIDDEN(__init_array_end = .); }
  .fini_array : { PROVIDE_HIDDEN(__fini_array_start = .); KEEP(*(.fini_array)) PROVIDE_HIDDEN(__fini_array_end = .); }
  .data : { *(.data .data.*) }
  .got : { *(.got) *(.igot) }
  .got.plt : { *(.got.plt) *(.igot.plt) }
  .bss : { *(.bss .bss.*) *(COMMON) }
}
";

/// Severity: build break (category D: valid link refused).
/// Reference: GNU ld 2.44 (and 2.42) places input sections and its own
/// linker-made relocation sections wherever the script's patterns put
/// them; for a static executable, `.rela.dyn : { PROVIDE_HIDDEN(
/// __rela_iplt_start = .); *(.rela.iplt) PROVIDE_HIDDEN(__rela_iplt_end
/// = .); *(.rela.*) }` collects the IRELATIVE records first and the program
/// runs (prints `hello 1`). The same happens with `*(.rela.iplt) *(.rela.*)`.
/// Repro: `gcc -static prog.c -Wl,-T,script.ld` with the script above
/// (x86-64, glibc 2.39 static). bald's GNU mode refuses: "linker script:
/// .rela.dyn: the linker's own .rela.dyn contents must come first in it,
/// before any input section or data" -- although a static executable has
/// no dynamic relocations of its own (the linker-made `.rela.dyn` part is
/// empty; only `.rela.iplt` has records).
/// Offender: `crates/bald-layout-script-state/src/lib.rs` `Replayed::collect`
/// (the check fires for an absorbed linker-made section at a non-zero
/// offset even when its size is 0).
#[test]
fn a34_scriptrun_01_static_rela_dyn_holding_rela_iplt_before_other_relocations_links() {
    if !have("gcc") || !Path::new("/usr/lib/x86_64-linux-gnu/libc.a").exists() {
        return;
    }
    let dir = scratch("01");
    std::fs::write(dir.join("script.ld"), RELA_DYN_SCRIPT).unwrap();
    gcc_link(&dir, STATIC_PROGRAM, &["-static", "-Wl,-T,script.ld"], "prog")
        .unwrap_or_else(|err| panic!("GNU ld 2.44 links this static program; bald refused it: {err}"));
    assert_eq!(run(&dir, "prog"), (Some(0), "hello 1\n".to_owned()));
}

const TLS_PROGRAM: &str = r#"
#include <stdio.h>
__thread long a8 = 5;                                  /* .tdata, 8-aligned */
__thread long z64[2] __attribute__((aligned(64)));     /* .tbss, 64-aligned */
long pad[3] = {1};
int main(void) { z64[1] = 3; printf("%ld %ld\n", a8, z64[1]); return 0; }
"#;

/// Severity: wrong-output (category A: the program crashes or prints nothing).
/// Reference: LLD 23 (and GNU ld 2.44) start PT_TLS at an address aligned
/// to its `p_align` (the largest TLS input alignment), which static glibc's
/// `__libc_setup_tls` relies on: it copies the TLS image to a `p_align`-
/// aligned block and computes no first-byte offset. `gcc -static
/// -fuse-ld=lld -Wl,-z,separate-code` of the program above: LLD 23 puts
/// `.tdata` at a page boundary (PT_TLS 0x2a4000, `p_memsz` 0x90,
/// `p_align` 0x40) and the program prints `5 3`.
/// Repro: the same command with bald as ld.lld: PT_TLS starts at an
/// address that is only 8-aligned (0x2a5c20 at `-O0`, 0x2a5bd8 at `-O1`:
/// `.tdata` keeps its own alignment after the `-z separate-code` page
/// step), `p_memsz` 0x70, `p_align` 0x40, so the linker's TP offsets
/// disagree with glibc's block: the program segfaults (`-O1`) or exits 0
/// without printing (`-O0`); C++ programs segfault in `__libc_setup_tls`
/// or `__ctype_init`. The same happens with `-static-pie`; without
/// `-z separate-code`, or in GNU mode, PT_TLS is aligned.
/// Offender: ld.lld-mode `-z separate-code` address assignment of the first
/// TLS section (`crates/bald-layout-assign-sections/src/lib.rs`
/// `order_sections`, whose A34-TLSLAYOUT-03 repair keeps `.tdata`'s own
/// alignment; only LLD's `-N` layout leaves PT_TLS unaligned).
#[test]
fn a34_scriptrun_02_lld_static_separate_code_aligns_pt_tls() {
    if !have("gcc") || !Path::new("/usr/lib/x86_64-linux-gnu/libc.a").exists() {
        return;
    }
    let dir = scratch("02");
    gcc_link(&dir, TLS_PROGRAM, &["-static", "-fuse-ld=lld", "-Wl,-z,separate-code"], "prog").unwrap();
    let readelf = Command::new("readelf").args(["-lW"]).arg(dir.join("prog")).output().unwrap();
    let tls = String::from_utf8_lossy(&readelf.stdout)
        .lines()
        .find(|l| l.trim_start().starts_with("TLS"))
        .map(|l| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .expect("PT_TLS");
    let vaddr = u64::from_str_radix(tls[2].trim_start_matches("0x"), 16).unwrap();
    let align = u64::from_str_radix(tls[7].trim_start_matches("0x"), 16).unwrap();
    assert_eq!(
        run(&dir, "prog"),
        (Some(0), "5 3\n".to_owned()),
        "static glibc needs PT_TLS aligned to p_align (p_vaddr {vaddr:#x}, p_align {align:#x})"
    );
    assert_eq!(vaddr % align, 0, "PT_TLS p_vaddr {vaddr:#x} is not p_align {align:#x} aligned");
}

/// Severity: build break (category D: valid link refused).
/// Reference: LLD 23 drops an `ONLY_IF_RO` description whose inputs are
/// writable together with its body, symbol assignments included, then uses
/// the following `ONLY_IF_RW` description of the same name; a weak
/// reference to the dropped description's symbol stays 0. `gcc
/// -fuse-ld=lld prog.c -Wl,-T,oif.ld` with `SECTIONS { .oif : ONLY_IF_RO
/// { oif_ro = .; KEEP(*(.oif)) } .oif : ONLY_IF_RW { oif_rw = .;
/// KEEP(*(.oif)) } } INSERT AFTER .data;` links with LLD 23 and prints
/// `ro=0 rw=1`.
/// Repro: the same with bald as ld.lld: "error[malformed-input]: undefined
/// or cyclic linker alias `oif_ro`". With the two descriptions in the other
/// order bald links and matches LLD. (A34-SCRIPTLAYOUT-09's repair cleared
/// `.` assignments of dropped ONLY_IF bodies but not symbol assignments.)
/// Offender: ld.lld-mode handling of dropped ONLY_IF bodies
/// (`crates/bald-layout-script-walk/src/walker.rs` `handle_command`;
/// script-alias resolution of `oif_ro`).
#[test]
fn a34_scriptrun_03_lld_dropped_only_if_ro_symbol_stays_weak_undefined() {
    if !have("gcc") {
        return;
    }
    let dir = scratch("03");
    std::fs::write(
        dir.join("oif.ld"),
        "SECTIONS { .oif : ONLY_IF_RO { oif_ro = .; KEEP(*(.oif)) } .oif : ONLY_IF_RW { oif_rw = .; KEEP(*(.oif)) } } INSERT AFTER .data;\n",
    )
    .unwrap();
    let program = r#"
#include <stdio.h>
#include <stdint.h>
static uintptr_t L(const void *p) { uintptr_t v = (uintptr_t)p; __asm__("" : "+r"(v)); return v; }
__attribute__((used, section(".oif"))) long oif_val = 4242;
extern char oif_ro[] __attribute__((weak)), oif_rw[] __attribute__((weak));
int main(void) { printf("ro=%d rw=%d\n", L(oif_ro) == L(&oif_val), L(oif_rw) == L(&oif_val)); return 0; }
"#;
    gcc_link(&dir, program, &["-fuse-ld=lld", "-Wl,-T,oif.ld"], "prog")
        .unwrap_or_else(|err| panic!("LLD 23 links this; bald (ld.lld) refused: {err}"));
    assert_eq!(run(&dir, "prog"), (Some(0), "ro=0 rw=1\n".to_owned()));
}

const RISCV_SYSROOT: &str = "/usr/riscv64-linux-gnu";

/// Severity: build break (category D: valid link refused).
/// Reference: GNU ld 2.44 (riscv64 cross build) links a RISC-V PIE with
/// the two `INSERT` fragments below (a `SUBALIGN(64)` table after `.tbss`;
/// a section with an inner `. = ALIGN(64)`, a `PROVIDE` and a top-level
/// assignment reading the table's start symbol, after `.rodata`), relaxing
/// as usual; the program runs under qemu-riscv64 and prints
/// `pv c=77 new_eq=1 ...`, `ex_plus=8 al_ok=1`, `ctors=BDCE`, `dtora`.
/// Repro: `riscv64-linux-gnu-gcc -pie main.o a.o b.o defaults.ld
/// -Wl,-T,k.ld` with bald as `ld`: "error[invalid-invocation]: INSERT
/// addresses and program headers do not settle". With `--no-relax` bald
/// links, so the 16-round INSERT address loop and RISC-V relaxation (code
/// size depends on the symbol addresses, which depend on the
/// address-dependent `ALIGN` padding) never reach a fixed point; GNU ld
/// converges. Found by random script generation (seed 195); the program is
/// that case reduced, layout-sensitive.
/// Offender: `crates/bald-layout-assign-addresses/src/insert.rs`
/// (`for _ in 0..16` settle loop) with RISC-V relaxation.
#[test]
fn a34_scriptrun_04_riscv_gnu_insert_script_with_relaxation_settles() {
    let cc = "riscv64-linux-gnu-gcc";
    let sysroot = std::env::var("BALD_TEST_RISCV64_SYSROOT").unwrap_or_else(|_| RISCV_SYSROOT.into());
    if !have(cc) || !have("qemu-riscv64-static") || !Path::new(&sysroot).exists() {
        return;
    }
    let dir = scratch("04");
    std::fs::write(
        dir.join("k.ld"),
        "SECTIONS {
  reg_x8 : SUBALIGN(64) {
    HIDDEN(start_rs0 = .);
    KEEP(*(SORT_NONE(.rs0.*)))
  }
} INSERT AFTER .tbss;
SECTIONS {
  .alsec : { . = ALIGN(64); al_sym = .; LONG(0) }
  PROVIDE(pv_new = start_rs0);
  ex_plus = start_rs0 + 8;
} INSERT AFTER .rodata;
",
    )
    .unwrap();
    std::fs::write(
        dir.join("defaults.ld"),
        "end_rs0 = 0x1000; addr_rs0 = 0x1000; size_rs0 = 0; mid_rs0 = 0x1000; dc_start = 0x1000; dc_end = 0x1000; pv_unused = 0;\n",
    )
    .unwrap();
    let main = r#"#include <stdio.h>
#include <elf.h>
#include <unistd.h>
extern char start_rs0[], end_rs0[];
extern char addr_rs0[]; extern char size_rs0[]; extern char mid_rs0[];
extern unsigned char dc_start[], dc_end[];
extern long pv_c; extern char pv_new[]; extern char pv_unused[] __attribute__((weak));
extern char ex_plus[], al_sym[];
struct ent { long v; };
char ctor_log[256]; int ctor_n;
void logc(char c) { if (ctor_n < 255) ctor_log[ctor_n++] = c; }
__attribute__((constructor(101))) static void ctor1_m(void) { logc('B'); }
__attribute__((constructor(65000))) static void ctor4_m(void) { logc('E'); }
__attribute__((destructor(65535))) static void dtor0_m(void) { char b[8] = "dtorX\n"; b[4] = 'a'; write(1, b, 6); }
int main(void) {
  { long n=0, s=0; for (struct ent *p=(struct ent*)start_rs0; (char*)p<end_rs0; p++) { n++; s = s*31 + p->v; printf("rs0[%ld]=%ld\n", n, p->v); }
    printf("rs0 bytes=%ld n=%ld sum=%ld\n", (long)(end_rs0-start_rs0), n, s); }
  printf("rs0 addr_eq=%d\n", (int)(addr_rs0 == start_rs0));
  { printf("dc bytes=%ld:", (long)(dc_end-dc_start)); for (unsigned char *p=dc_start; p<dc_end; p++) printf("%02x", *p); printf("\n"); }
  printf("pv c=%ld new_eq=%d unused=%d\n", pv_c, pv_new == start_rs0 + 0, pv_unused != 0);
  printf("ex_plus=%ld al_ok=%d\n", (long)(ex_plus - start_rs0), (int)(((uintptr_t)al_sym) % 64 == 0));
  printf("ctors=%.*s\n", ctor_n, ctor_log);
  fflush(stdout);
}
"#;
    let a = "#include <stdint.h>\n#include <stdio.h>\n#include <unistd.h>\n#include <string.h>\nstruct ent { long v; };\nlong pv_c = 77;\nextern void logc(char c);\n__attribute__((constructor(5000))) static void ctor2_a(void) { logc('C'); }\n";
    let b = "#include <stdint.h>\n#include <stdio.h>\n#include <unistd.h>\n#include <string.h>\nstruct ent { long v; };\n__attribute__((used, aligned(32), section(\".rs0.05\"))) struct ent rs0_e0 = { 204 };\nextern void logc(char c);\n__attribute__((constructor(200))) static void ctor3_b(void) { logc('D'); }\n";
    // Preserve the original layout and cover the ALIGN/page-boundary states
    // that otherwise depend on the cross compiler and glibc version.
    for (rodata, relro) in [(0, 0), (63, 64), (64, 64), (127, 64), (255, 0)] {
        let mut padding = String::new();
        if rodata != 0 {
            padding.push_str(&format!(
                "__attribute__((used,section(\".rodata.open53pad\"))) const char open53_ro[{rodata}] = {{1}};\n"
            ));
        }
        if relro != 0 {
            padding.push_str("extern long pv_c;\n__attribute__((used,section(\".data.rel.ro.open53pad\"))) void *const open53_relro[8] = {&pv_c,&pv_c,&pv_c,&pv_c,&pv_c,&pv_c,&pv_c,&pv_c};\n");
        }
        cc_link(
            &dir,
            cc,
            &["-O1", "-fPIE"],
            &[("main.c", main), ("a.c", a), ("b.c", b), ("padding.c", &padding)],
            &["-pie", "defaults.ld", "-Wl,-T,k.ld"],
            "prog",
        )
        .unwrap_or_else(|err| {
            panic!("GNU ld links this RISC-V PIE (rodata={rodata}, relro={relro}); bald refused: {err}")
        });
        let (code, out) = run_with(&dir, Some(("qemu-riscv64-static", &sysroot)), "prog");
        assert_eq!(code, Some(0), "rodata={rodata}, relro={relro}: {out}");
        for line in ["ex_plus=8 al_ok=1\n", "ctors=BDCE\n", "dtora\n"] {
            assert!(out.contains(line), "missing {line:?} in {out}");
        }
    }
}

/// Severity: build break (category D: valid link refused).
/// Reference: GNU ld 2.44 (and 2.42) link an x86-64 PIE with the single
/// fragment `SECTIONS { .alsec : { . = ALIGN(64); al_sym = .; LONG(0) } }
/// INSERT BEFORE .data;` (a section whose size depends on its own address,
/// placed after the RELRO region the built-in script page-aligns with
/// `DATA_SEGMENT_RELRO_END`); the program prints `al_ok=1`.
/// Repro: `gcc -pie prog.c -Wl,-T,al.ld` with bald as `ld`:
/// "error[invalid-invocation]: INSERT addresses and program headers do not
/// settle". It links with `-z norelro`, `-no-pie` or `-static-pie`. Found
/// by random script generation (seed 659), every other statement removed.
/// Different trigger from A34-SCRIPTRUN-04 (no relaxation involved here;
/// RISC-V's case also fails with `-z norelro`).
/// Offender: `crates/bald-layout-assign-addresses/src/insert.rs` settle loop
/// (RELRO end alignment vs the address-dependent `ALIGN` padding of the
/// inserted section oscillates).
#[test]
fn a34_scriptrun_05_gnu_pie_insert_before_data_with_inner_align_settles() {
    if !have("gcc") {
        return;
    }
    let dir = scratch("05");
    std::fs::write(
        dir.join("al.ld"),
        "SECTIONS { .alsec : { . = ALIGN(64); al_sym = .; LONG(0) } } INSERT BEFORE .data;\n",
    )
    .unwrap();
    let program = "#include <stdio.h>\n#include <stdint.h>\nextern char al_sym[];\n\
                   int main(void) { printf(\"al_ok=%d\\n\", (int)((uintptr_t)al_sym % 64 == 0)); return 0; }\n";
    gcc_link(&dir, program, &["-pie", "-Wl,-T,al.ld"], "prog")
        .unwrap_or_else(|err| panic!("GNU ld 2.44 links this PIE; bald refused: {err}"));
    assert_eq!(run(&dir, "prog"), (Some(0), "al_ok=1\n".to_owned()));
    // Immediate binding includes this BEFORE-.data section in GNU RELRO.
    // Its leading body ALIGN must also settle when RELRO packs backwards.
    gcc_link(&dir, program, &["-pie", "-Wl,-z,now,-T,al.ld"], "prog-now")
        .unwrap_or_else(|err| panic!("GNU ld 2.44 links this immediate-binding PIE; bald refused: {err}"));
    assert_eq!(run(&dir, "prog-now"), (Some(0), "al_ok=1\n".to_owned()));
}

/// Severity: wrong-output (category A: the program segfaults).
/// Reference: LLD 23 lays `.tbss` out right after `.tdata` (PT_TLS covers
/// both) whatever an `INSERT AFTER .eh_frame` section before them does;
/// `gcc -static-pie -fuse-ld=lld prog.c -Wl,-T,reg.ld` with
/// `SECTIONS { reg40 ALIGN(256) : { LONG(1) } } INSERT AFTER .eh_frame;`
/// prints `5 7` for every size of the `filler` array.
/// Repro: the same with bald as ld.lld. When `reg40` lands exactly on a page
/// boundary (filler of 769 bytes here: `reg40` at 0xae000), `.tdata` moves
/// on to 0xaf008 but `.tbss` keeps its earlier address 0xae020 -- below
/// `.tdata`, outside PT_TLS's file image -- so the TLS block is wrong and
/// the program dies with SIGSEGV (`-static` likewise: `.tdata` 0x2a6008,
/// `.tbss` 0x2a5020). Found by random script generation (seed 463, a C++
/// program crashing in `malloc` from `_dl_non_dynamic_init`). The test scans
/// filler sizes (at `-O0`; 769 bytes breaks here) so it does not
/// depend on one exact libc layout.
/// Offender: ld.lld-mode INSERT address assignment of `.tbss` (placed from a
/// stale `.tdata` address after the RW segment start moves a page;
/// `crates/bald-layout-assign-addresses/src/insert.rs`).
#[test]
fn a34_scriptrun_06_lld_insert_keeps_tbss_after_tdata() {
    if !have("gcc") || !Path::new("/usr/lib/x86_64-linux-gnu/libc.a").exists() {
        return;
    }
    let dir = scratch("06");
    std::fs::write(dir.join("reg.ld"), "SECTIONS { reg40 ALIGN(256) : { LONG(1) } } INSERT AFTER .eh_frame;\n")
        .unwrap();
    let mut broken = Vec::new();
    for step in 0..18 {
        let program = format!(
            "#include <stdio.h>\n__thread long td = 5;\n__thread long tb[4];\n\
             const char filler[{}] = {{1}};\n\
             int main(void) {{ tb[2] = 7; printf(\"%ld %ld\\n\", td, tb[2]); return 0; }}\n",
            step * 256 + 1
        );
        let out = format!("prog{step}");
        let source = format!("{out}.c");
        cc_link(&dir, "gcc", &["-O0"], &[(&source, &program)], &["-static-pie", "-fuse-ld=lld", "-Wl,-T,reg.ld"], &out)
            .unwrap();
        let result = run(&dir, &out);
        if result != (Some(0), "5 7\n".to_owned()) {
            broken.push((step * 256 + 1, result));
        }
    }
    assert!(broken.is_empty(), "programs with these filler sizes run wrong (LLD 23: all print `5 7`): {broken:?}");
}

/// Severity: wrong-output (category A: wrong value read from a data command).
/// Reference: GNU ld 2.44 (and 2.42) evaluate data commands in the final
/// pass, so a `QUAD(ADDR(.reg))` in a section placed *before* `.reg` sees
/// `.reg`'s final address even when `.reg` ends up empty and is removed
/// (its address is where `.` stood, the value `PROVIDE(start_rs0 = .)`
/// inside it gets): with the two `INSERT` fragments below, `gcc -no-pie`
/// prints `0 0 1` (`ADDR(.reg) - start_rs0`, `SIZEOF(.reg)`,
/// `QUAD(ADDR(.reg)) == start_rs0`).
/// Repro: bald as `ld` prints `-4202752 0 1` (at `-O0`: `-4203008 0 0`):
/// the forward `ADDR()` of the removed section reads 0 in the first data
/// command (a top-level
/// `x = ADDR(.reg)` after it, or a backward reference, or the same layout
/// written as one full `-T` script, all give the right value). Found by
/// random script generation (seeds 459, 713, 749, 780: x86-64 and AArch64,
/// PIE and non-PIE).
/// Offender: GNU-mode INSERT data-command evaluation
/// (`crates/bald-layout-assign-addresses/src/insert.rs` `data_writes` input
/// for removed output sections referenced ahead of their position).
#[test]
fn a34_scriptrun_07_gnu_insert_data_command_reads_forward_addr_of_removed_section() {
    if !have("gcc") {
        return;
    }
    let dir = scratch("07");
    std::fs::write(
        dir.join("dq.ld"),
        "SECTIONS { .dcmd ALIGN(8) : { dc_start = .; QUAD(ADDR(.reg) - start_rs0) QUAD(SIZEOF(.reg)) QUAD(ADDR(.reg)) } } INSERT BEFORE .rodata;\n\
         SECTIONS { .reg ALIGN(256) : { PROVIDE(start_rs0 = .); *(.nothing) } } INSERT BEFORE .init_array;\n",
    )
    .unwrap();
    let program = "#include <stdio.h>\nextern long dc_start[];\nextern char start_rs0[];\n\
                   int main(void) { printf(\"%ld %ld %d\\n\", dc_start[0], dc_start[1], dc_start[2] == (long)start_rs0); return 0; }\n";
    gcc_link(&dir, program, &["-no-pie", "-Wl,-T,dq.ld"], "prog").unwrap();
    assert_eq!(run(&dir, "prog"), (Some(0), "0 0 1\n".to_owned()));
}

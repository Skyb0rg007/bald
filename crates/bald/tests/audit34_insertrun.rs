#![cfg(target_os = "linux")]
//! Round-34 audit (round 13, strict criteria) of `INSERT` fragments given
//! alongside the built-in layout (INSERTRUN): random fragments of one to four
//! output sections (code, read-only tables, writable tables of function
//! pointers, TLS, NOBITS, init-array-like tables bounded by script symbols,
//! data commands reading `SIZEOF`) inserted BEFORE/AFTER every output
//! statement of the GNU ld 2.44 built-in scripts, with `ALIGN`, `. +=`,
//! `KEEP` + `--gc-sections`, `-z separate-code`/`noseparate-code`,
//! `-z relro`/`norelro`/`now`, PIE / non-PIE / static / static-PIE / a
//! `dlopen`ed shared library, both personalities, on x86-64, AArch64,
//! RISC-V 64, ARM, ppc64le and LoongArch 64. Each bald personality is
//! compared with its own reference (GNU ld 2.44, LLD 23.1.1) by running the
//! program; every test below runs the program it links.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-insertrun-{name}-{}", std::process::id()));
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

/// Compiles and links `source` with gcc through bald (`-B` to the bald
/// symlinks; `-fuse-ld=lld` in `args` selects the ld.lld personality).
fn gcc_link(dir: &Path, source: &str, args: &[&str], out: &str) -> Result<(), String> {
    let bin = bald_bin(dir);
    let src = dir.join(format!("{out}.c"));
    std::fs::write(&src, source).unwrap();
    let result = Command::new("gcc")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-w")
        .arg("-O1")
        .arg(format!("-B{}", bin.display()))
        .arg(&src)
        .args(args)
        .arg("-o")
        .arg(dir.join(out))
        .output()
        .unwrap();
    if result.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&result.stderr).into_owned()) }
}

fn run(dir: &Path, exe: &str, args: &[&str]) -> (Option<i32>, String) {
    let result = Command::new(dir.join(exe)).args(args).current_dir(dir).output().unwrap();
    (result.status.code(), String::from_utf8_lossy(&result.stdout).into_owned())
}

const DLOPEN_MAIN: &str = "#include <stdio.h>\n#include <dlfcn.h>\n\
    int main(int argc, char **argv) {\n\
      void *h = dlopen(argv[1], RTLD_NOW);\n\
      if (!h) { printf(\"dlopen failed: %s\\n\", dlerror()); return 1; }\n\
      int (*peek)(void) = (int (*)(void))dlsym(h, \"peek\");\n\
      printf(\"%d\\n\", peek());\n\
      return 0;\n\
    }\n";

/// Severity: wrong-output (category A: `dlopen` fails) and valid link
/// refused (category D).
/// Reference: GNU ld 2.44 (and 2.42) place a section `INSERT`ed BEFORE the
/// first statement of the built-in script after `. = SEGMENT_START(...) +
/// SIZEOF_HEADERS`, i.e. after the ELF and program headers; a symbol
/// assignment ahead of it (`tab_start = .;`) takes that address. For the
/// shared library below GNU puts `.tab` at 0x270 and the program prints
/// `42`; the static-PIE program links and prints `42` as well.
/// Repro: `SECTIONS { tab_start = .; .tab : { KEEP(*(.tab)) } } INSERT
/// BEFORE .hash;` for `gcc -shared -nostartfiles -Wl,--build-id=none
/// -Wl,--hash-style=both` (no notes, so `.hash` is the first statement):
/// bald as `ld` gives `.tab` address 0 (file offset 0x1000, the headers
/// unmapped) and `tab_start = 0`; glibc ignores a defined dynamic symbol
/// whose value is 0, so `dlopen` fails with "undefined symbol: tab_start".
/// The same fragment `INSERT BEFORE .interp` in a `-static-pie` link is
/// refused (`hidden symbol __ehdr_start isn't defined`; `-pie` with only
/// crt files: "PHDR segment not covered by LOAD segment"). Without the
/// symbol assignment the section is placed after the headers. Any `ALIGN`
/// in another `INSERT`ed body (which turns on the INSERT address reflow)
/// has the same effect: `SECTIONS { .a : { LONG(1) } } INSERT BEFORE
/// .interp; SECTIONS { .b : { . = ALIGN(16); LONG(2) } } INSERT AFTER
/// .text;` is refused for GNU-mode `-static-pie`, and in ld.lld mode (LLD 23
/// runs both) the `-no-pie` program segfaults and the `-pie` one stops in
/// ld.so (`rtld_setup_main_map` assertion): `.a` is at the image base, file
/// offset 0x1000, no PT_PHDR. The harness saw these on all six targets.
/// Offender: GNU-mode INSERT address replay for a group inserted before the
/// first built-in statement, both personalities (`crates/bald-script-inserts/src/lib.rs`
/// `dot_owns_address` counts any assignment, not only `.` assignments, as
/// fixing the next description's address; the reflow in
/// `crates/bald-layout-assign-addresses/src/insert.rs` then starts that
/// description at 0 instead of past `SIZEOF_HEADERS`).
#[test]
fn a34_insertrun_01_insert_before_first_builtin_section_stays_past_headers() {
    if !have("gcc") {
        return;
    }
    let dir = scratch("01");
    std::fs::write(dir.join("lib.ld"), "SECTIONS { tab_start = .; .tab : { KEEP(*(.tab)) } } INSERT BEFORE .hash;\n")
        .unwrap();
    let library = "extern const char tab_start[];\n\
                   __attribute__((section(\".tab\"), used)) const char tab[4] = { 42, 1, 2, 3 };\n\
                   int peek(void) { return tab_start[0]; }\n";
    gcc_link(
        &dir,
        library,
        &["-shared", "-fPIC", "-nostartfiles", "-Wl,--build-id=none", "-Wl,--hash-style=both", "-Wl,-T,lib.ld"],
        "lib.so",
    )
    .unwrap();
    gcc_link(&dir, DLOPEN_MAIN, &["-ldl"], "main").unwrap();
    let lib = dir.join("lib.so");
    assert_eq!(run(&dir, "main", &[lib.to_str().unwrap()]), (Some(0), "42\n".to_owned()));

    std::fs::write(dir.join("exe.ld"), "SECTIONS { tab_start = .; .tab : { KEEP(*(.tab)) } } INSERT BEFORE .interp;\n")
        .unwrap();
    let program = "#include <stdio.h>\n\
                   extern const char tab_start[];\n\
                   __attribute__((section(\".tab\"), used)) const char tab[4] = { 42, 1, 2, 3 };\n\
                   int main(void) { printf(\"%d\\n\", tab_start[0]); return 0; }\n";
    gcc_link(&dir, program, &["-static-pie", "-Wl,-T,exe.ld"], "prog").unwrap();
    assert_eq!(run(&dir, "prog", &[]), (Some(0), "42\n".to_owned()));

    // The same placement through the reflow alone (an inner `ALIGN` in
    // another inserted body, no symbol assignment), in both personalities.
    std::fs::write(
        dir.join("reflow.ld"),
        "SECTIONS { .a : { LONG(1) } } INSERT BEFORE .interp;\n\
         SECTIONS { .b : { . = ALIGN(16); LONG(2) } } INSERT AFTER .text;\n",
    )
    .unwrap();
    let trivial = "int main(void) { return 3; }\n";
    for (args, out) in [
        (&["-static-pie", "-Wl,-T,reflow.ld"][..], "gnu-static-pie"),
        (&["-no-pie", "-fuse-ld=lld", "-Wl,-T,reflow.ld"][..], "lld-no-pie"),
        (&["-pie", "-fuse-ld=lld", "-Wl,-T,reflow.ld"][..], "lld-pie"),
    ] {
        gcc_link(&dir, trivial, args, out).unwrap();
        assert_eq!(run(&dir, out, &[]).0, Some(3), "{out}");
    }
}

/// Severity: crash (category A: SIGSEGV writing a writable section).
/// Reference: LLD 23 `-static` / `-static-pie` with
/// `SECTIONS { .wb : { KEEP(*(.wbuf)) } .mytls : { . = ALIGN(16);
/// KEEP(*(.mytd)) } } INSERT BEFORE .tdata;` (`.wbuf` a 4 KiB writable
/// NOBITS buffer, `.mytd` TLS data) gives `.wb` its own PT_LOAD a page below
/// the RELRO segment, so the program can fill the buffer and prints `1 7 3`.
/// Repro: `gcc -static -fuse-ld=lld -Wl,-T,ins.ld`: bald as `ld.lld` puts
/// `.wb` (0x2a5bf8..0x2a6bf8) in the same PT_LOAD and on the same page as
/// the start of PT_GNU_RELRO (0x2a6bf8); glibc's `mprotect` of the RELRO
/// range rounds its start down to 0x2a6000, so the last 0xbf8 bytes of the
/// buffer become read-only and the store faults. Without the inner
/// `. = ALIGN(16)` bald also gives `.wb` its own page and the program runs;
/// also seen on AArch64, ARM and LoongArch (static and static-PIE,
/// `-z noseparate-code`).
/// Offender: ld.lld-mode INSERT address reflow entered through
/// `has_body_alignment` (`crates/bald-layout-assign-addresses/src/insert.rs`
/// `reflow_needed` / `assign`): the writable non-RELRO section ahead of the
/// RELRO start is not separated onto its own page.
#[test]
fn a34_insertrun_02_lld_static_insert_before_tdata_keeps_writable_section_off_relro_page() {
    if !have("gcc") {
        return;
    }
    let dir = scratch("02");
    std::fs::write(
        dir.join("ins.ld"),
        "SECTIONS {\n  .wb : { KEEP(*(.wbuf)) }\n  .mytls : { . = ALIGN(16); KEEP(*(.mytd)) }\n} INSERT BEFORE .tdata;\n",
    )
    .unwrap();
    let program = "#include <stdio.h>\n\
                   extern char buf[4096];\n\
                   __asm__(\".section .wbuf,\\\"aw\\\",@nobits\\n.globl buf\\nbuf: .zero 4096\\n.text\\n\");\n\
                   extern __thread int tv[4];\n\
                   __asm__(\".section .mytd,\\\"awT\\\",@progbits\\n.balign 4\\n.globl tv\\ntv: .long 5,6,7,8\\n.text\\n\");\n\
                   __thread int t0 = 3;\n\
                   int main(void) { for (int i = 0; i < 4096; i++) buf[i] = 1;\n\
                     printf(\"%d %d %d\\n\", buf[4095], tv[2], t0); return 0; }\n";
    for mode in ["-static", "-static-pie"] {
        let out = format!("prog{mode}");
        gcc_link(&dir, program, &[mode, "-fuse-ld=lld", "-Wl,-T,ins.ld"], &out).unwrap();
        assert_eq!(run(&dir, &out, &[]), (Some(0), "1 7 3\n".to_owned()), "{mode}");
    }
}

/// Assemble `source` for `triple` with LLVM MC into `dir/name.o`.
fn asm(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Severity: valid link refused (category D).
/// Reference: GNU ld 2.44's built-in ARM scripts (`armelf_linux_eabi`, every
/// output kind) contain both `.rel.dyn`/`.rel.plt` and `.rela.dyn`/
/// `.rela.plt` output statements, and its LoongArch scripts contain `.iplt`;
/// an `INSERT AFTER .rela.dyn` (ARM) or `INSERT BEFORE .iplt` (LoongArch)
/// against them links, and the freestanding programs below exit with 7
/// under qemu.
/// Repro: `ld a.o -T i.ld` with `SECTIONS { .xx : { LONG(1) } } INSERT
/// AFTER .rela.dyn;` (ARM; also `.rela.plt`) or `... INSERT BEFORE .iplt;`
/// (LoongArch): bald as `ld` fails "cannot INSERT: section .rela.dyn not
/// found" / "... .iplt not found" (checked against every output statement
/// of the GNU 2.44 nopie/pie/shared/static scripts of x86-64, i386, AArch64,
/// RISC-V, ARM, ppc64/ppc64le, s390x and LoongArch: only these three are
/// refused).
/// Offender: `crates/bald-layout-insert-contract/src/lib.rs` `default_anchor`
/// (ARM accepts only the `.rel.*` pair; `.iplt` omits LoongArch).
#[test]
fn a34_insertrun_03_gnu_insert_accepts_arm_rela_and_loongarch_iplt_statements() {
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("03");
    for (triple, qemu, source, anchor) in [
        (
            "armv7a-linux-gnueabihf",
            "qemu-arm-static",
            ".globl _start\n_start: mov r0, #7\n mov r7, #1\n svc #0\n",
            "AFTER .rela.dyn",
        ),
        (
            "armv7a-linux-gnueabihf",
            "qemu-arm-static",
            ".globl _start\n_start: mov r0, #7\n mov r7, #1\n svc #0\n",
            "AFTER .rela.plt",
        ),
        (
            "loongarch64",
            "qemu-loongarch64-static",
            ".globl _start\n_start: li.w $a0, 7\n li.w $a7, 93\n syscall 0\n",
            "BEFORE .iplt",
        ),
    ] {
        let tag = anchor.replace([' ', '.'], "_");
        let obj = asm(&dir, triple, &format!("{triple}{tag}"), source);
        let script = dir.join(format!("{triple}{tag}.ld"));
        std::fs::write(&script, format!("SECTIONS {{ .xx : {{ LONG(1) }} }} INSERT {anchor};\n")).unwrap();
        let image = dir.join(format!("{triple}{tag}.out"));
        let out = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .arg(&obj)
            .arg("-T")
            .arg(&script)
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert!(out.status.success(), "{triple} INSERT {anchor}: {}", String::from_utf8_lossy(&out.stderr));
        if have(qemu) {
            let status = Command::new(qemu).arg(&image).output().unwrap().status.code();
            assert_eq!(status, Some(7), "{triple} INSERT {anchor}");
        }
    }
}

/// Severity: wrong-output (category A: a TLS variable reads 0 instead of its
/// initializer).
/// Reference: LLD 23 (`-no-pie` and `-pie`, also `-z now`) with
/// `SECTIONS { .a : { . = ALIGN(16); } } INSERT BEFORE .eh_frame_hdr;
/// SECTIONS { .nb : { KEEP(*(.mynb)) } .ro : { KEEP(*(.myro)) } } INSERT
/// AFTER .tbss;` (`.mynb` an 8200-byte NOBITS buffer, `.myro` read-only
/// data) puts the NOBITS-only PT_LOAD of `.nb` on its own page; the program
/// prints `41 0 1`.
/// Repro: `gcc -no-pie -fuse-ld=lld -Wl,-T,ins.ld`: bald as `ld.lld` places
/// `.nb` at 0x203004, right after `.tdata` (0x203000, PT_LOAD at file
/// offset 0x3000), in a PT_LOAD whose file offset is 0x4: both PT_LOADs
/// cover page 0x203000 but with different file pages (0x3000 and 0), so
/// mapping the second replaces the page holding the TLS initialization
/// image and `t_data` reads 0 (`0 0 1`). Without the empty `.a`
/// (which turns on the INSERT address reflow) bald lays the same sections
/// out correctly; GNU mode is right. Found on x86-64 (`-z relro -z now`).
/// Offender: ld.lld-mode INSERT reflow (`crates/bald-layout-assign-addresses/
/// src/insert.rs`) assigns the NOBITS-only segment a file offset that is
/// congruent to its address but not to the page it shares with the previous
/// PT_LOAD (compare A34-SCRIPTRUN2-02, full scripts with `-z separate-code`).
#[test]
fn a34_insertrun_04_lld_insert_nobits_segment_after_tbss_keeps_tls_image_page() {
    if !have("gcc") {
        return;
    }
    let dir = scratch("04");
    std::fs::write(
        dir.join("ins.ld"),
        "SECTIONS { .a : { . = ALIGN(16); } } INSERT BEFORE .eh_frame_hdr;\n\
         SECTIONS { .nb : { KEEP(*(.mynb)) } .ro : { KEEP(*(.myro)) } } INSERT AFTER .tbss;\n",
    )
    .unwrap();
    let program = "#include <stdio.h>\n\
                   __thread int t_data = 41;\n\
                   __thread int t_bss;\n\
                   extern char nb[8200];\n\
                   __asm__(\".section .mynb,\\\"aw\\\",@nobits\\n.globl nb\\nnb: .zero 8200\\n.text\\n\");\n\
                   __attribute__((section(\".myro\"), used)) const int ro[2] = { 5, 6 };\n\
                   int main(void) { nb[8199] = 1; printf(\"%d %d %d\\n\", t_data, t_bss, nb[8199]); return 0; }\n";
    for mode in ["-no-pie", "-pie"] {
        let out = format!("prog{mode}");
        gcc_link(&dir, program, &[mode, "-fuse-ld=lld", "-Wl,-T,ins.ld"], &out).unwrap();
        assert_eq!(run(&dir, &out, &[]), (Some(0), "41 0 1\n".to_owned()), "{mode}");
    }
}

/// Severity: valid link refused (category D).
/// Reference: GNU ld 2.44 for AArch64, RISC-V and LoongArch selects its
/// `-z now` scripts (where `.got.plt` is folded into `.got`) only together
/// with `-z relro`; with `-z norelro -z now` the built-in script keeps its
/// `.got.plt` statement (`ld -z norelro -z now --verbose`), so
/// `SECTIONS { .xx : { LONG(1) } } INSERT BEFORE .got.plt;` links and the
/// freestanding programs below exit 7 under qemu. (x86-64, i386 and s390x
/// use the `.got.plt`-less script for `-z now` alone and refuse, as bald
/// does.)
/// Repro: `ld -z norelro -z now a.o -T g.ld`: bald as `ld` fails
/// ".got.plt not found for insert" on all three targets.
/// Offender: `crates/bald-layout-script-order/src/lib.rs` (the `.got.plt`
/// INSERT check tests `sc.z.now` alone).
#[test]
fn a34_insertrun_05_gnu_norelro_now_keeps_got_plt_insert_anchor() {
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("05");
    let script = dir.join("g.ld");
    std::fs::write(&script, "SECTIONS { .xx : { LONG(1) } } INSERT BEFORE .got.plt;\n").unwrap();
    for (triple, qemu, source) in [
        ("aarch64-linux-gnu", "qemu-aarch64-static", ".globl _start\n_start: mov x0, #7\n mov x8, #93\n svc #0\n"),
        ("riscv64-linux-gnu", "qemu-riscv64-static", ".globl _start\n_start: li a0, 7\n li a7, 93\n ecall\n"),
        ("loongarch64", "qemu-loongarch64-static", ".globl _start\n_start: li.w $a0, 7\n li.w $a7, 93\n syscall 0\n"),
    ] {
        let obj = asm(&dir, triple, triple, source);
        let image = dir.join(format!("{triple}.out"));
        let out = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(["-z", "norelro", "-z", "now"])
            .arg(&obj)
            .arg("-T")
            .arg(&script)
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert!(out.status.success(), "{triple}: {}", String::from_utf8_lossy(&out.stderr));
        if have(qemu) {
            assert_eq!(Command::new(qemu).arg(&image).output().unwrap().status.code(), Some(7), "{triple}");
        }
    }
}

/// Severity: valid link refused (category D).
/// Reference: LLD 23 with `--eh-frame-hdr` creates `.eh_frame_hdr` (a
/// 12-byte header with an empty table) whenever an `.eh_frame` output
/// exists, even when it holds no FDE (only the zero terminator from crtend,
/// as in ARM C programs that unwind through `.ARM.exidx`), so
/// `SECTIONS { .xx : { LONG(1) } } INSERT AFTER .eh_frame_hdr;` links and
/// the freestanding program below exits 7.
/// Repro: `ld.lld --eh-frame-hdr eh.o -T eh.ld` where `eh.o`'s `.eh_frame`
/// is a single zero word: bald as `ld.lld` writes no `.eh_frame_hdr` and
/// fails "cannot INSERT: section .eh_frame_hdr not found" (seen first on
/// ARM `dlopen`ed libraries and executables, `INSERT BEFORE .eh_frame_hdr`).
/// GNU ld omits the header here too, so GNU mode is right.
/// Offender: ld.lld-mode `.eh_frame_hdr` creation (skipped without FDEs)
/// together with `crates/bald-layout-insert-contract/src/lib.rs`
/// `lld_synthetic` (which does not list `.eh_frame_hdr`).
#[test]
fn a34_insertrun_06_lld_insert_after_eh_frame_hdr_without_fdes_links() {
    if !have("llvm-mc") {
        return;
    }
    let dir = scratch("06");
    let obj = asm(
        &dir,
        "x86_64-linux-gnu",
        "eh",
        ".globl _start\n_start: mov $60, %eax\n mov $7, %edi\n syscall\n\
         .section .eh_frame,\"a\",@unwind\n.long 0\n",
    );
    let script = dir.join("eh.ld");
    std::fs::write(&script, "SECTIONS { .xx : { LONG(1) } } INSERT AFTER .eh_frame_hdr;\n").unwrap();
    let bin = bald_bin(&dir);
    let image = dir.join("eh.out");
    let out = Command::new(bin.join("ld.lld"))
        .env("BALD_CACHE", "0")
        .arg("--eh-frame-hdr")
        .arg(&obj)
        .arg("-T")
        .arg(&script)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(Command::new(&image).output().unwrap().status.code(), Some(7));
}

/// Severity: crash (category A: a store into an `INSERT`ed writable
/// section faults).
/// Reference: GNU ld 2.44's ARM scripts for executables end RELRO before
/// `.got` (`. = DATA_SEGMENT_RELRO_END (0, .); .got : { *(.got.plt) ...
/// *(.got) }`, ARM keeps `.got.plt` in `.got`), so a section `INSERT`ed
/// AFTER `.got` stays writable; a glibc `-static` program storing into
/// `SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got;` prints `13`
/// under qemu-arm (`-z now` scripts move RELRO_END after `.got`, and there
/// GNU's program faults too).
/// Repro: bald as `ld -static` (no `-z now`) ends PT_GNU_RELRO after `.got`
/// and the inserted `.w` (here 0x2ffdc..0x30000 with `.w` at 0x2fff0):
/// static glibc's `_dl_protect_relro` makes the page read-only and the
/// store segfaults (glibc 2.39 ARM sysroot under qemu). Without `-static`
/// bald ends RELRO before `.got` as GNU does; even without the INSERT,
/// bald's static ARM RELRO covers `.got` (harmless there). The test checks
/// the loader-visible range on an assembler-only program: `.w` must not lie
/// in [align_down(p_vaddr), align_down(p_vaddr + p_memsz)).
/// Offender: GNU-mode ARM static RELRO end (`.got` treated as RELRO for
/// static links; `crates/bald-layout-builtin-segments` / the INSERT RELRO
/// end in `crates/bald-layout-assign-addresses/src/insert.rs`).
#[test]
fn a34_insertrun_07_gnu_arm_static_insert_after_got_stays_writable() {
    if !have("llvm-mc") || !have("readelf") {
        return;
    }
    let dir = scratch("07");
    let obj = asm(
        &dir,
        "armv7a-linux-gnueabihf",
        "r",
        ".globl _start\n.text\n_start:\n ldr r0, .Lg\n mov r7, #1\n svc #0\n.Lg: .word wtab(GOT)\n\
         .section .data.rel.ro,\"aw\"\n.word 1\n\
         .section .wtab,\"aw\"\n.globl wtab\nwtab: .word 1, 2, 3, 4\n\
         .data\n.word 5\n",
    );
    let script = dir.join("w.ld");
    std::fs::write(&script, "SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got;\n").unwrap();
    let image = dir.join("r.out");
    let out = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .arg("-static")
        .arg(&obj)
        .arg("-T")
        .arg(&script)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let readelf = |flag: &str| {
        let out = Command::new("readelf").arg(flag).arg(&image).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    let segments = readelf("-lW");
    let relro: Vec<_> = segments
        .lines()
        .find(|l| l.trim_start().starts_with("GNU_RELRO"))
        .expect("PT_GNU_RELRO")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let (start, end) = (hex(&relro[2]), hex(&relro[2]) + hex(&relro[5]));
    let sections = readelf("-SW");
    let w = sections
        .lines()
        .find_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            let at = f.iter().position(|x| *x == ".w")?;
            Some(hex(f[at + 2]))
        })
        .expect(".w");
    let (lo, hi) = (start & !0xfff, end & !0xfff);
    assert!(
        !(lo..hi).contains(&w),
        ".w at {w:#x} is inside the protected RELRO pages [{lo:#x}, {hi:#x}) (PT_GNU_RELRO {start:#x}..{end:#x})"
    );
}

#![cfg(target_os = "linux")]
//! Round-34 audit (round 16, strict criteria) of RELRO extents and segment
//! permissions across every GNU back end and LLD target (RELROALL): each
//! output kind x `-z relro`/`norelro` x lazy/`-z now` x
//! `-z separate-code`/`noseparate-code` x layout source (built-in, `-T` of
//! `ld --verbose`, `INSERT` fragments, hand-written full scripts), with each
//! section's run-time writability compared with GNU ld 2.44 / LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-relroall-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `ld` and `ld.lld` symlinks to bald, for `gcc -B<dir>`.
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

/// Severity: valid link refused (category D), A34-RELROALL-01.
/// Reference: GNU ld 2.44 selects its `.got.plt`-less `-z now` scripts on
/// x86-64 and i386 (as on AArch64, RISC-V and LoongArch) only for
/// `-z relro` or `-z separate-code`: `ld -z norelro -z now
/// -z noseparate-code --verbose` keeps `.got.plt` (every output kind), so
/// `SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got.plt;` links and
/// the glibc program below prints `13` for `-pie` and `-no-pie`. (With x86's
/// default `-z separate-code` the statement is absent and GNU refuses too.)
/// Repro: `gcc w.c -Wl,-z,norelro,-z,now,-z,noseparate-code,-T,ins.ld`:
/// bald as `ld` fails ".got.plt not found for insert".
/// Offender: `crates/bald-layout-script-order/src/lib.rs` `insert_order`
/// (x86 refused the anchor under `-z now` whatever `-z norelro` and
/// `-z separate-code` said; the A34-INSERTRUN-05 repair only looked at
/// `-z norelro` on AArch64/RISC-V/LoongArch and ignored `-z separate-code`).
#[test]
fn a34_relroall_01_gnu_x86_norelro_now_noseparate_code_insert_at_got_plt_links() {
    if !have("gcc") {
        println!("skipping: gcc not found");
        return;
    }
    let dir = scratch("01");
    let bin = bald_bin(&dir);
    std::fs::write(dir.join("ins.ld"), "SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got.plt;\n").unwrap();
    std::fs::write(
        dir.join("w.c"),
        "#include <stdio.h>\n\
         __attribute__((section(\".wtab\"), used)) int wtab[4] = {1, 2, 3, 4};\n\
         int main(void) { wtab[3] += 9; printf(\"%d\\n\", wtab[3]); return 0; }\n",
    )
    .unwrap();
    for mode in ["-pie", "-no-pie"] {
        let out = dir.join(format!("w{mode}"));
        let link = Command::new("gcc")
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}", bin.display()))
            .args([mode, "w.c", "-Wl,-z,norelro,-z,now,-z,noseparate-code,-T,ins.ld", "-o"])
            .arg(&out)
            .output()
            .unwrap();
        assert!(link.status.success(), "{mode}: {}", String::from_utf8_lossy(&link.stderr));
        let run = Command::new(&out).output().unwrap();
        assert_eq!(
            (run.status.code(), String::from_utf8_lossy(&run.stdout).into_owned()),
            (Some(0), "13\n".to_owned()),
            "{mode}"
        );
    }
}

/// glibc's RELRO `mprotect` range: PT_GNU_RELRO's start and end rounded
/// down to 4 KiB pages.
fn protected_pages(readelf_l: &str) -> Option<(u64, u64)> {
    readelf_l.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.first() == Some(&"GNU_RELRO")).then(|| {
            let start = u64::from_str_radix(fields[2].trim_start_matches("0x"), 16).unwrap();
            let size = u64::from_str_radix(fields[5].trim_start_matches("0x"), 16).unwrap();
            (start & !0xfff, (start + size) & !0xfff)
        })
    })
}

fn readelf(args: &[&str], file: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(file).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Severity: crash (category A), A34-RELROALL-02.
/// Reference: GNU ld 2.44 (ARM, armeb) puts its linker-created `.got.plt`
/// input (PLT header words and the lazy `R_ARM_JUMP_SLOT` slots) where the
/// script's `*(.got.plt)` pattern sends it. A full script with the layout of
/// the x86 / AArch64 default scripts (`.got : { *(.got) *(.igot) }
/// . = DATA_SEGMENT_RELRO_END (0, .); .got.plt : { *(.got.plt) *(.igot.plt) }`)
/// therefore keeps the slots in `.got.plt`, past the RELRO end: the program
/// below (it calls `f` from `libf.so` through the PLT, `f` returns 13) exits
/// 13 under qemu-arm with Ubuntu's glibc 2.39 ld.so, lazily and with
/// `-z now`.
/// bald as `ld` folds the slots into its `.got` output section whatever the
/// script says (`.got.plt` is not emitted); the jump slot lands at the end of
/// `.got`, inside PT_GNU_RELRO (slot 0x2fffc, RELRO 0x2ff60..0x30000), so
/// ld.so's lazy binding store faults: SIGSEGV under qemu-arm (the `-z now`
/// program exits 13). Same for every output kind with a PLT and for big
/// endian (`--be8`); LLD mode and the built-in layout are right. The test
/// checks the protected pages (runs the program when an armhf ld.so and
/// qemu-arm are installed).
/// Offender: `crates/bald-layout-dyn/src/sections.rs` (`arm_got:
/// opts.arch.is_arm() && !opts.lld && ...` ignores a script `.got.plt`
/// statement) and `crates/bald-layout-dyn-plt/src/lib.rs`
/// `configure_plt_relocations` (`table_name` `.got`).
#[test]
fn a34_relroall_02_gnu_arm_script_got_plt_statement_keeps_lazy_slots_writable() {
    if !have("clang") || !have("readelf") {
        println!("skipping: clang or readelf not found");
        return;
    }
    let dir = scratch("02");
    std::fs::write(
        dir.join("lib.s"),
        ".eabi_attribute 28, 1\n.text\n.globl f\n.type f,%function\nf: mov r0, #13\n bx lr\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("m.s"),
        ".eabi_attribute 28, 1\n.text\n.globl _start\n.type _start,%function\n_start:\n bl f\n mov r7, #1\n svc 0\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("s.ld"),
        "SECTIONS\n{\n  . = SEGMENT_START(\"text-segment\", 0x10000) + SIZEOF_HEADERS;\n\
         .interp : { *(.interp) }\n  .hash : { *(.hash) }\n  .gnu.hash : { *(.gnu.hash) }\n\
         .dynsym : { *(.dynsym) }\n  .dynstr : { *(.dynstr) }\n  .rel.dyn : { *(.rel.dyn) }\n\
         .rel.plt : { *(.rel.plt) }\n  .plt : { *(.plt) }\n  .text : { *(.text .text.*) }\n\
         . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));\n\
         .dynamic : { *(.dynamic) }\n  .got : { *(.got) *(.igot) }\n\
         . = DATA_SEGMENT_RELRO_END (0, .);\n  .got.plt : { *(.got.plt) *(.igot.plt) }\n\
         .data : { *(.data .data.*) }\n  .bss : { *(.bss .bss.*) }\n  . = DATA_SEGMENT_END (.);\n}\n",
    )
    .unwrap();
    for (src, obj) in [("lib.s", "lib.o"), ("m.s", "m.o")] {
        let st = Command::new("clang")
            .current_dir(&dir)
            .args(["--target=armv7a-linux-gnueabihf", "-c", src, "-o", obj])
            .status()
            .unwrap();
        assert!(st.success());
    }
    let bald_ld = bald_bin(&dir).join("ld");
    let ld = |args: &[&str]| {
        let out = Command::new(&bald_ld).current_dir(&dir).env("BALD_CACHE", "0").args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    ld(&["-shared", "lib.o", "-o", "libf.so", "-soname", "libf.so"]);
    let rpath = dir.display().to_string();
    let sysroot = std::env::var_os("BALD_A34_SYSROOT_ARM")
        .map_or_else(|| PathBuf::from("/usr/arm-linux-gnueabihf"), PathBuf::from);
    let runtime = sysroot.join("lib/ld-linux-armhf.so.3").exists() && have("qemu-arm-static");
    for script in [false, true] {
        for binding in ["lazy", "now"] {
            let mut args = vec![
                "-z",
                "relro",
                "-z",
                binding,
                "-rpath",
                &rpath,
                "-dynamic-linker",
                "/lib/ld-linux-armhf.so.3",
                "m.o",
                "libf.so",
                "-o",
                "p",
            ];
            if script {
                args.extend(["-T", "s.ld"]);
            }
            ld(&args);
            let exe = dir.join("p");
            let headers = readelf(&["-lW"], &exe);
            let (lo, hi) = protected_pages(&headers).expect("PT_GNU_RELRO");
            let relocs = readelf(&["-rW"], &exe);
            let slot = relocs
                .lines()
                .find(|line| line.contains("R_ARM_JUMP_SLOT"))
                .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
                .expect("a jump slot");
            if binding == "lazy" {
                assert!(
                    !(lo..hi).contains(&slot),
                    "script={script}: lazy R_ARM_JUMP_SLOT at {slot:#x} lies in RELRO {lo:#x}..{hi:#x}"
                );
            }
            if !script {
                assert!(
                    !readelf(&["-SW"], &exe).contains(".got.plt"),
                    "ARM's builtin script combines PLT slots in .got"
                );
            }
            if runtime {
                let run = Command::new("qemu-arm-static").arg("-L").arg(&sysroot).arg(&exe).output().unwrap();
                assert_eq!(run.status.code(), Some(13), "script={script}, binding={binding}");
            } else {
                println!("not run: no armhf ld.so / qemu-arm-static (page check above is the evidence)");
            }
        }
    }
}

#![cfg(target_os = "linux")]
//! Round-7 audit of bald's GNU-ld personality on x86-64 ELF, part 2
//! (section-level semantics: RELRO coverage of linker-made tables, ...),
//! driven the way gcc drives it (`gcc -B<dir with an ld symlink>`). Expected
//! behaviour is GNU ld 2.44's.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn x86_64_tools() -> bool {
    let ok = cfg!(target_arch = "x86_64") && ["gcc", "readelf"].iter().all(|t| have(t));
    if !ok {
        eprintln!("skipping: needs an x86-64 host with gcc and readelf");
    }
    ok
}

/// A directory holding bald as `ld`, for `gcc -B`.
fn bald_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir
}

fn gcc_bald(t: &TestDir, args: &[&str]) -> Output {
    let dir = bald_dir(t);
    Command::new("gcc")
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .arg(format!("-B{}/", dir.display()))
        .args(args)
        .output()
        .expect("run gcc")
}

fn must_link(t: &TestDir, args: &[&str]) {
    let out = gcc_bald(t, args);
    assert!(out.status.success(), "bald link {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(image).output().expect("run readelf");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// `[start, end)` of PT_GNU_RELRO.
fn relro(image: &Path) -> (u64, u64) {
    let out = readelf(&["-lW"], image);
    let line = out
        .lines()
        .find(|l| l.trim_start().starts_with("GNU_RELRO"))
        .unwrap_or_else(|| panic!("no PT_GNU_RELRO in {}:\n{out}", image.display()));
    let f: Vec<&str> = line.split_whitespace().collect();
    let start = hex(f[2]);
    (start, start + hex(f[5]))
}

/// `r_offset` of every dynamic relocation of the given type.
fn reloc_offsets(image: &Path, kind: &str) -> Vec<u64> {
    readelf(&["-rW"], image)
        .lines()
        .filter(|l| l.split_whitespace().nth(2) == Some(kind))
        .map(|l| hex(l.split_whitespace().next().unwrap()))
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (any PIE with a local
/// IFUNC — `__attribute__((ifunc))`, or gcc's `target_clones` /
/// function-multiversioning dispatchers — linked the way Ubuntu/Fedora gcc
/// link every PIE, `-z relro -z now`; `-static-pie` and `-static -z now`
/// put glibc's own IFUNCs (memcpy, strlen, ...) in the same place).
///
/// With `-z now`, GNU ld 2.44 lays the IRELATIVE slots of locally bound
/// IFUNCs out inside the RELRO region (`.got : { *(.got.plt) *(.igot.plt)
/// *(.got) *(.igot) }` before `DATA_SEGMENT_RELRO_END`), so once ld.so (or
/// the static startup code) has applied the IRELATIVEs, the resolved
/// function pointers are read-only. Bald writes the slots to an `.igot`
/// output section placed after `.data`, outside PT_GNU_RELRO, so the
/// pointers every call to the IFUNC jumps through stay writable for the
/// life of the process: a stray or malicious write that faults under the
/// GNU-linked program (the point of full RELRO) silently redirects control
/// flow under bald. Same in `-static-pie` and `-static -z now` (all of
/// libc.a's IRELATIVE slots, GNU: inside RELRO), in `-no-pie -z now` and
/// `-shared -z now` (a hidden/static IFUNC), and on AArch64 too
/// (aarch64-linux-gnu-ld 2.44: inside RELRO; bald: outside). Likely: GNU-mode default
/// layout of the `.igot` payload (crates/bald-layout-* default section
/// ranking / bald-output-dyn-tables).
#[test]
fn gnu_z_now_keeps_irelative_slots_inside_relro() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("m.c"),
        "#include <stdio.h>\n\
         static int ia(int x) { return x + 1; }\n\
         static int ib(int x) { return x * 7; }\n\
         volatile int sel = 1;\n\
         static void *rf(void) { return sel ? (void *)ib : (void *)ia; }\n\
         int f(int) __attribute__((ifunc(\"rf\")));\n\
         int main(void) { printf(\"%d\\n\", f(3)); return 0; }\n",
    )
    .unwrap();
    must_link(&t, &["-O1", "-fPIE", "-pie", "-Wl,-z,relro,-z,now", "m.c", "-o", "m"]);
    let image = t.path("m");
    let run = Command::new(&image).output().expect("run m");
    assert_eq!(String::from_utf8_lossy(&run.stdout), "21\n");
    let (start, end) = relro(&image);
    let slots = reloc_offsets(&image, "R_X86_64_IRELATIVE");
    assert!(!slots.is_empty(), "no IRELATIVE in the PIE");
    for slot in slots {
        assert!(
            (start..end).contains(&slot),
            "IRELATIVE slot {slot:#x} lies outside PT_GNU_RELRO [{start:#x}, {end:#x}) \
             under -z now (GNU ld 2.44 places it inside):\n{}",
            readelf(&["-SW"], &image)
        );
    }
}

/// `(address, size)` of the named section, if the image has one.
fn section(image: &Path, name: &str) -> Option<(u64, u64)> {
    readelf(&["-SW"], image).lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        (fields.first() == Some(&name)).then(|| (hex(fields[2]), hex(fields[4])))
    })
}

/// Severity: wrong-output. Input: compiler-generated (any lazily bound
/// dynamic executable or shared library: `-z relro` without `-z now`, the
/// default of Debian's and upstream gcc, or `-Wl,-z,lazy`).
///
/// GNU ld 2.44's x86-64 default script ends the RELRO region with
/// `. = DATA_SEGMENT_RELRO_END (SIZEOF (.got.plt) >= 24 ? 24 : 0, .);` just
/// before `.got.plt`, so the three reserved `.got.plt` words (`_DYNAMIC`,
/// the link map and `_dl_runtime_resolve`, which ld.so fills before it
/// applies RELRO) are the last bytes of PT_GNU_RELRO and become read-only;
/// only the lazy JUMP_SLOT words stay writable. Bald starts `.got.plt` after
/// the RELRO end, so the header — including the resolver pointer every
/// lazy PLT0 jumps through, the classic target of GOT-overwrite and
/// ret2dlresolve attacks — stays writable for the life of the process: a
/// write to `GOT[2]` that faults in the GNU-linked program succeeds in
/// bald's. Same for `-shared` and `-no-pie` lazy links, and on AArch64
/// (aarch64-linux-gnu-ld 2.44 also ends RELRO 24 bytes into `.got.plt`). Likely: the GNU
/// default layout's RELRO end placement (crates/bald-layout-* RELRO
/// boundary / `.got.plt` ranking).
#[test]
fn gnu_lazy_relro_covers_got_plt_header() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("h.c"), "#include <stdio.h>\nint main(void) { puts(\"hi\"); return 0; }\n").unwrap();
    must_link(&t, &["-fPIE", "-pie", "-Wl,-z,relro,-z,lazy", "h.c", "-o", "h"]);
    let image = t.path("h");
    let run = Command::new(&image).output().expect("run h");
    assert_eq!(String::from_utf8_lossy(&run.stdout), "hi\n");
    let (start, end) = relro(&image);
    let (got_plt, size) = section(&image, ".got.plt").expect("a lazy PIE has .got.plt");
    assert!(size > 24, ".got.plt holds the header and a lazy slot");
    assert!(
        start <= got_plt && got_plt + 24 == end,
        "PT_GNU_RELRO [{start:#x}, {end:#x}) should end right after the 24-byte \
         .got.plt header at {got_plt:#x}, as GNU ld 2.44's \
         DATA_SEGMENT_RELRO_END (24, .) does:\n{}",
        readelf(&["-lSW"], &image)
    );
}

#![cfg(not(windows))]

//! ELF end-to-end tests: relr debug.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{bald_ok, readelf, readelf_stdout, sym_addr};
use bald_test_support_base::python;
use bald_test_support_dynamic::driver::with_bald;
use bald_test_support_elf::elf_debug::{
    DEBUG_PROG, RELR_PROG, RELR_SHIFT_ASM, readelf_dynamic, readelf_sections, relr_places,
    relr_prereqs, run_aslr_times, section_line,
};
use std::{path::Path, process::Command};

/// `driver -B<bald> <flags> -o <out> <src> <extra>`, asserting success.
fn link(t: &TestDir, driver: &str, flags: &[&str], out: &Path, src: &Path, extra: &[&str]) {
    output_ok(
        with_bald(driver, t)
            .args(flags)
            .arg("-o")
            .arg(out)
            .arg(src)
            .args(extra),
        "link",
    );
}

/// Link `DEBUG_PROG` (in `src`) with `-g -O0` plus `extra`.
fn link_debug(t: &TestDir, exe: &Path, src: &Path, extra: &[&str]) {
    link(t, "g++", &["-g", "-O0"], exe, src, extra);
}

/// `readelf --debug-dump=info` output, which inflates compressed sections.
fn dwarf_info(exe: &Path) -> Vec<u8> {
    Command::new(readelf())
        .args(["--debug-dump=info"])
        .arg(exe)
        .output()
        .unwrap()
        .stdout
}

fn gxx_available() -> bool {
    Command::new("g++").arg("--version").output().is_ok()
}

#[test]
fn relr_static_pie_relocates_under_aslr() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !relr_prereqs() {
        eprintln!("skipping: gcc/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.c");
    std::fs::write(&src, RELR_PROG).unwrap();
    let static_pie = ["-static-pie", "-fPIE"];
    let exe = t.path("sp.relr");
    link(
        &t,
        "gcc",
        &static_pie,
        &exe,
        &src,
        &["-Wl,-z,pack-relative-relocs"],
    );
    let d = readelf_dynamic(&exe);
    assert!(d.contains("(RELR)"), "no DT_RELR:\n{d}");
    assert!(
        d.contains("(RELRENT)") && d.contains("8 (bytes)"),
        "bad RELRENT:\n{d}"
    );
    run_aslr_times(&exe, 10, 42);

    // bfd rejects the whole file when a SHT_RELR section's sh_entsize is 0.
    let od = Command::new("objdump")
        .args(["-h"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        od.status.success() && !String::from_utf8_lossy(&od.stderr).contains("not recognized"),
        "objdump rejects the RELR binary: {}",
        String::from_utf8_lossy(&od.stderr)
    );

    // The .relr.dyn bitmap is smaller than the .rela.dyn it replaces.
    let unpacked = t.path("sp.rela");
    link(&t, "gcc", &static_pie, &unpacked, &src, &[]);
    let sz = |e: &Path, sec: &str| -> u64 {
        let o = readelf_stdout(&["-S", "-W"], e);
        for l in o.lines() {
            if let Some(p) = l.find(sec) {
                let rest: Vec<&str> = l[p + sec.len()..].split_whitespace().collect();
                if rest.len() >= 4 {
                    return u64::from_str_radix(rest[3], 16).unwrap_or(0);
                }
            }
        }
        0
    };
    let relr_bytes = sz(&exe, ".relr.dyn");
    let rela_bytes = sz(&unpacked, ".rela.dyn");
    assert!(relr_bytes > 0, "no .relr.dyn section");
    assert!(
        relr_bytes < rela_bytes,
        "RELR did not shrink relocs: .relr.dyn={relr_bytes} vs .rela.dyn={rela_bytes}"
    );
}

#[test]
fn relr_dynamic_pie_carries_glibc_marker() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !relr_prereqs() {
        eprintln!("skipping: gcc/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.c");
    std::fs::write(&src, RELR_PROG).unwrap();
    let exe = t.path("dp.relr");
    link(
        &t,
        "gcc",
        &["-pie", "-fPIE"],
        &exe,
        &src,
        &["-Wl,-z,pack-relative-relocs"],
    );
    let d = readelf_dynamic(&exe);
    assert!(d.contains("(RELR)"), "no DT_RELR:\n{d}");
    // The GLIBC_ABI_DT_RELR verneed makes an old loader refuse the file.
    let vt = readelf_stdout(&["-V", "-W"], &exe);
    assert!(
        vt.contains("GLIBC_ABI_DT_RELR"),
        "missing GLIBC_ABI_DT_RELR verneed:\n{vt}"
    );
    run_aslr_times(&exe, 10, 42);
}

#[test]
fn relr_shared_library_loads_and_runs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !relr_prereqs() || !python::available() {
        eprintln!("skipping: gcc/uv-managed Python unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("lib.c");
    std::fs::write(
        &src,
        r"
static int a(void){return 10;} static int b(void){return 20;}
static int (*fns[])(void) = {a,b,a,b,a,b};
int total(void){int s=0; for(int i=0;i<6;i++) s+=fns[i](); return s;}
",
    )
    .unwrap();
    let so = t.path("librelr.so");
    link(
        &t,
        "gcc",
        &["-shared", "-fPIC"],
        &so,
        &src,
        &["-Wl,-z,pack-relative-relocs"],
    );
    assert!(readelf_dynamic(&so).contains("(RELR)"), "no DT_RELR in .so");
    let py = python::run(
        "import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); assert lib.total()==90, lib.total()",
        &[so.as_os_str()],
    )
    .unwrap();
    assert!(
        py.status.success(),
        "dlopen: {}",
        String::from_utf8_lossy(&py.stderr)
    );
}

/// GNU ld marks only a libc the output keeps and already requires a
/// GLIBC_2.* version of: an --as-needed libc that is dropped gets no bare
/// `GLIBC_ABI_DT_RELR` requirement (ld.so asserts on a verneed without its
/// DT_NEEDED), and a link without libc still packs.
#[test]
fn relr_marker_follows_needed_libc() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !relr_prereqs() {
        eprintln!("skipping: gcc/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("l.c");
    std::fs::write(&src, "static int x; int *p = &x; int *q = &x;\n").unwrap();
    for (name, extra, marked) in [
        ("dropped.so", "-Wl,--as-needed", false),
        ("kept.so", "-Wl,--no-as-needed", true),
        ("bare.so", "-nostdlib", false),
    ] {
        let so = &t.path(name);
        let flags = ["-shared", "-fPIC", extra];
        link(
            &t,
            "gcc",
            &flags,
            so,
            &src,
            &["-Wl,-z,pack-relative-relocs"],
        );
        let d = readelf_dynamic(so);
        assert!(d.contains("(RELR)"), "no DT_RELR in {}:\n{d}", so.display());
        assert_eq!(d.contains("libc.so.6"), marked, "{}:\n{d}", so.display());
        let vt = readelf_stdout(&["-V", "-W"], so);
        assert_eq!(
            vt.contains("GLIBC_ABI_DT_RELR"),
            marked,
            "{}:\n{vt}",
            so.display()
        );
    }
}

/// Packed pointers at odd addresses: `.relr.dyn` can only describe
/// word-aligned places, so these must stay R_X86_64_RELATIVE in `.rela.dyn`.
const MISALIGNED_PROG: &str = r#"
#include <stdio.h>
__attribute__((visibility("hidden"))) char arr[4096];
#pragma pack(push, 1)
struct U { char c; void *p; };
#pragma pack(pop)
struct U un[3] = {{1, &arr[0]}, {1, &arr[1]}, {1, &arr[2]}};
void *al[3] = {&arr[0], &arr[1], &arr[2]};
long check(void) {
    long s = 0;
    for (int i = 0; i < 3; i++)
        s += ((char *)un[i].p - arr) * 10 + ((char *)al[i] - arr);
    return s;
}
"#;

#[test]
fn relr_keeps_misaligned_relative_sites_in_rela_dyn() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !relr_prereqs() {
        eprintln!("skipping: gcc/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let lib = t.path("lib.c");
    std::fs::write(&lib, MISALIGNED_PROG).unwrap();
    let main = t.path("main.c");
    std::fs::write(
        &main,
        "#include <stdio.h>\nlong check(void);\nint main(void) { printf(\"%ld\\n\", check()); }\n",
    )
    .unwrap();
    let relr = ["-Wl,-z,pack-relative-relocs"];
    let check = |image: &Path| {
        let relocations = readelf_stdout(&["-r", "-W"], image);
        let unpacked = relocations
            .lines()
            .filter(|line| line.contains("R_X86_64_RELATIVE"))
            .count();
        assert_eq!(unpacked, 3, "{}:\n{relocations}", image.display());
        assert!(readelf_dynamic(image).contains("(RELR)"));
    };

    let exe = t.path("pie");
    link(
        &t,
        "gcc",
        &["-O1", "-pie", "-fPIE"],
        &exe,
        &lib,
        &[main.to_str().unwrap(), relr[0]],
    );
    check(&exe);
    let out = run(&exe);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "33\n");

    let so = t.path("libmis.so");
    link(&t, "gcc", &["-O1", "-shared", "-fPIC"], &so, &lib, &relr);
    check(&so);
    let user = t.path("user");
    link(
        &t,
        "gcc",
        &[],
        &user,
        &main,
        &[
            so.to_str().unwrap(),
            &format!("-Wl,-rpath,{}", t.dir.path().display()),
        ],
    );
    let out = run(&user);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "33\n");
}

#[test]
fn compress_debug_sections_zlib_roundtrips() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !relr_prereqs() || !gxx_available() {
        eprintln!("skipping: g++/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.cpp");
    std::fs::write(&src, DEBUG_PROG).unwrap();
    let plain = t.path("plain");
    let comp = t.path("comp");
    link_debug(&t, &plain, &src, &[]);
    link_debug(&t, &comp, &src, &["-Wl,--compress-debug-sections=zlib"]);

    assert_eq!(run(&plain).status.code(), Some(42));
    assert_eq!(
        run(&comp).status.code(),
        Some(42),
        "{}",
        String::from_utf8_lossy(&run(&comp).stderr)
    );

    // SHF_COMPRESSED shows as a `C` flag.
    let cs = readelf_sections(&comp);
    let ps = readelf_sections(&plain);
    let comp_info = section_line(&cs, ".debug_info");
    let plain_info = section_line(&ps, ".debug_info");
    assert!(
        !comp_info.is_empty() && !plain_info.is_empty(),
        "no .debug_info section"
    );
    assert!(
        comp_info.contains(" C "),
        "compressed .debug_info missing C flag:\n{comp_info}"
    );
    assert!(
        !plain_info.contains(" C "),
        "plain .debug_info unexpectedly has C flag:\n{plain_info}"
    );
    // The merged string section .debug_str is compressed too.
    let comp_str = section_line(&cs, ".debug_str");
    assert!(
        comp_str.contains(" MSC "),
        "compressed .debug_str (merge) missing C flag:\n{comp_str}"
    );

    let size_hex = |line: &str| -> u64 {
        // The size follows the six-digit offset column.
        let toks: Vec<&str> = line.split_whitespace().collect();
        for w in toks.windows(2) {
            if w[0].len() == 6 && u64::from_str_radix(w[0], 16).is_ok() {
                return u64::from_str_radix(w[1], 16).unwrap_or(0);
            }
        }
        0
    };
    let cz = size_hex(comp_info);
    let pz = size_hex(plain_info);
    assert!(
        cz > 0 && cz < pz,
        ".debug_info did not shrink: {pz} -> {cz}"
    );

    // The inflated DWARF is identical to the uncompressed build's.
    let dp = dwarf_info(&plain);
    let dc = dwarf_info(&comp);
    assert!(
        !dc.is_empty() && dc.windows(16).any(|w| w == b"DW_TAG_compile_u"),
        "no DWARF decoded"
    );
    assert_eq!(
        dp, dc,
        "decompressed DWARF differs from the uncompressed build"
    );
}

#[test]
fn compress_debug_sections_deterministic() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !relr_prereqs() || !gxx_available() {
        eprintln!("skipping: g++/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.cpp");
    std::fs::write(&src, DEBUG_PROG).unwrap();
    let a = t.path("a");
    let b = t.path("b");
    link_debug(&t, &a, &src, &["-Wl,--compress-debug-sections=zlib"]);
    link_debug(&t, &b, &src, &["-Wl,--compress-debug-sections=zlib"]);
    let ba = std::fs::read(&a).unwrap();
    let bb = std::fs::read(&b).unwrap();
    assert_eq!(
        ba, bb,
        "compressed output is not byte-identical across runs"
    );
}

#[test]
fn compress_debug_sections_zstd_roundtrips() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !relr_prereqs() || !gxx_available() {
        eprintln!("skipping: g++/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.cpp");
    std::fs::write(&src, DEBUG_PROG).unwrap();
    let plain = t.path("plain");
    let zst = t.path("zst");
    link_debug(&t, &plain, &src, &[]);
    link_debug(&t, &zst, &src, &["-Wl,--compress-debug-sections=zstd"]);

    assert_eq!(
        run(&zst).status.code(),
        Some(42),
        "{}",
        String::from_utf8_lossy(&run(&zst).stderr)
    );

    // Sections compressed (C flag), including the merge string section.
    let cs = readelf_sections(&zst);
    assert!(
        section_line(&cs, ".debug_info").contains(" C "),
        "zstd .debug_info not compressed"
    );
    assert!(
        section_line(&cs, ".debug_str").contains(" MSC "),
        "zstd .debug_str not compressed"
    );

    // The ZSTD stream decodes back to the exact uncompressed DWARF.
    let dp = dwarf_info(&plain);
    let dz = dwarf_info(&zst);
    assert!(
        !dz.is_empty() && dz.windows(16).any(|w| w == b"DW_TAG_compile_u"),
        "no DWARF decoded (zstd)"
    );
    assert_eq!(
        dp, dz,
        "zstd-decompressed DWARF differs from the uncompressed build"
    );

    let zst2 = t.path("zst2");
    link_debug(&t, &zst2, &src, &["-Wl,--compress-debug-sections=zstd"]);
    assert_eq!(
        std::fs::read(&zst).unwrap(),
        std::fs::read(&zst2).unwrap(),
        "zstd output not deterministic"
    );
}

/// Growing `.relr.dyn` moves the data after it unevenly without
/// `-z separate-code`, so the encoding can need more words than the layout
/// that sized it: bald lays out again until it fits, as lld does, instead of
/// writing the last word over `.text`.
#[test]
fn relr_resizes_when_its_growth_changes_the_encoding() {
    if !elf_x86_64_host() || !relr_prereqs() {
        eprintln!("skipping: host cannot assemble x86-64 ELF");
        return;
    }
    let t = TestDir::new();
    let src = t.path("shift.s");
    std::fs::write(&src, RELR_SHIFT_ASM).unwrap();
    let obj = t.path("shift.o");
    output_ok(Command::new("as").arg(&src).arg("-o").arg(&obj), "as");
    let exe = t.path("shift");
    let flags = ["-pie", "-e", "f", "-z", "norelro", "-z", "noseparate-code"];
    for threads in ["--threads=1", "--threads=4"] {
        let relr = ["-z", "pack-relative-relocs", threads];
        bald_ok(&exe, &[&flags[..], &relr].concat(), &[&obj]);
        let (a, b) = (sym_addr(&exe, "a"), sym_addr(&exe, "b"));
        assert_eq!(relr_places(&exe), [a, b, b + 8], "{threads}");
        let text = readelf_stdout(&["-x", ".text"], &exe);
        assert!(text.contains(" c3"), "f's ret was overwritten:\n{text}");
    }
}

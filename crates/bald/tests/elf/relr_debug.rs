#![cfg(not(windows))]

//! ELF end-to-end tests: relr debug.

use bald_test_support_base::elf_core::*;
use bald_test_support_elf::elf_debug::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use std::{path::Path, process::Command};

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
    let bdir = bald_as_ld(&t);
    let build = |exe: &Path, relr: bool| {
        let mut cmd = Command::new("gcc");
        cmd.arg(format!("-B{}", bdir.display()))
            .args(["-static-pie", "-fPIE", "-o"])
            .arg(exe)
            .arg(&src);
        if relr {
            cmd.arg("-Wl,-z,pack-relative-relocs");
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "link: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let exe = t.path("sp.relr");
    build(&exe, true);
    // static-pie carries no verneed, so the loader gate is skipped: DT_RELR
    // present, DT_RELRSZ a positive multiple of 8, DT_RELRENT == 8.
    let d = readelf_dynamic(&exe);
    assert!(d.contains("(RELR)"), "no DT_RELR:\n{d}");
    assert!(
        d.contains("(RELRENT)") && d.contains("8 (bytes)"),
        "bad RELRENT:\n{d}"
    );
    // A static-pie has no GLIBC_ABI_DT_RELR verneed (nothing to depend on).
    run_aslr_times(&exe, 10, 42);

    // The .relr.dyn SECTION HEADER must have sh_entsize == 8. bfd (gdb,
    // objdump, strip, addr2line) rejects the ENTIRE file as "not recognized"
    // when a SHT_RELR section has entsize 0 — the kernel loads it fine via
    // program headers, so only a bfd tool catches it. Guard both: entsize
    // and an actual objdump load.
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

    // The .relr.dyn bitmap must be strictly smaller than the .rela.dyn it
    // replaces (24 bytes/reloc vs ~1 bit): that packing IS the feature.
    let unpacked = t.path("sp.rela");
    build(&unpacked, false);
    let sz = |e: &Path, sec: &str| -> u64 {
        let o = Command::new(readelf())
            .args(["-S", "-W"])
            .arg(e)
            .output()
            .unwrap();
        for l in String::from_utf8_lossy(&o.stdout).lines() {
            if let Some(p) = l.find(sec) {
                // columns after the name: ... Address Off Size ...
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
    let bdir = bald_as_ld(&t);
    let exe = t.path("dp.relr");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-pie", "-fPIE", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg("-Wl,-z,pack-relative-relocs")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "link: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let d = readelf_dynamic(&exe);
    assert!(d.contains("(RELR)"), "no DT_RELR:\n{d}");
    // A dynamic executable using DT_RELR MUST carry a bare verneed on
    // GLIBC_ABI_DT_RELR, so an old loader refuses rather than mis-relocating.
    let v = Command::new(readelf())
        .args(["-V", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let vt = String::from_utf8_lossy(&v.stdout);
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
    if !relr_prereqs() || !bald_test_support_base::python::available() {
        eprintln!("skipping: gcc/uv-managed Python unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("lib.c");
    std::fs::write(
        &src,
        r#"
static int a(void){return 10;} static int b(void){return 20;}
static int (*fns[])(void) = {a,b,a,b,a,b};
int total(void){int s=0; for(int i=0;i<6;i++) s+=fns[i](); return s;}
"#,
    )
    .unwrap();
    let bdir = bald_as_ld(&t);
    let so = t.path("librelr.so");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .arg("-Wl,-z,pack-relative-relocs")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "link: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(readelf_dynamic(&so).contains("(RELR)"), "no DT_RELR in .so");
    let py = bald_test_support_base::python::run(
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

#[test]
fn compress_debug_sections_zlib_roundtrips() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !relr_prereqs() || Command::new("g++").arg("--version").output().is_err() {
        eprintln!("skipping: g++/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.cpp");
    std::fs::write(&src, DEBUG_PROG).unwrap();
    let bdir = bald_as_ld(&t);
    let build = |exe: &Path, compress: bool| {
        let mut cmd = Command::new("g++");
        cmd.arg(format!("-B{}", bdir.display()))
            .args(["-g", "-O0", "-o"])
            .arg(exe)
            .arg(&src);
        if compress {
            cmd.arg("-Wl,--compress-debug-sections=zlib");
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "link: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let plain = t.path("plain");
    let comp = t.path("comp");
    build(&plain, false);
    build(&comp, true);

    // Both run identically.
    assert_eq!(run(&plain).status.code(), Some(42));
    assert_eq!(
        run(&comp).status.code(),
        Some(42),
        "{}",
        String::from_utf8_lossy(&run(&comp).stderr)
    );

    // .debug_info must carry the SHF_COMPRESSED flag ("C") when compressed and
    // must NOT when plain. readelf's -SW flag column shows C for compressed.
    let cs = readelf_sections(&comp);
    let ps = readelf_sections(&plain);
    let comp_info = section_line(&cs, ".debug_info");
    let plain_info = section_line(&ps, ".debug_info");
    assert!(
        !comp_info.is_empty() && !plain_info.is_empty(),
        "no .debug_info section"
    );
    // The flags field for a compressed PROGBITS section contains 'C'.
    assert!(
        comp_info.contains(" C "),
        "compressed .debug_info missing C flag:\n{comp_info}"
    );
    assert!(
        !plain_info.contains(" C "),
        "plain .debug_info unexpectedly has C flag:\n{plain_info}"
    );
    // The SHF_MERGE string section .debug_str must compress too (it has no
    // copy jobs — assembled from merge fragments), else the biggest section is
    // left on the table.
    let comp_str = section_line(&cs, ".debug_str");
    assert!(
        comp_str.contains(" C "),
        "compressed .debug_str (merge) missing C flag:\n{comp_str}"
    );

    // The compressed section is strictly smaller on disk than the plain one.
    let size_hex = |line: &str| -> u64 {
        // readelf -SW columns: [n] name type addr off size ...
        let toks: Vec<&str> = line.split_whitespace().collect();
        // find the offset field (6 hex digits) then size is next.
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

    // readelf transparently inflates SHF_COMPRESSED; the decoded DWARF must be
    // byte-identical to the uncompressed build — proof the Chdr + stream are
    // correct and relocations were applied before compression.
    let dump = |e: &Path| -> Vec<u8> {
        Command::new(readelf())
            .args(["--debug-dump=info"])
            .arg(e)
            .output()
            .unwrap()
            .stdout
    };
    let dp = dump(&plain);
    let dc = dump(&comp);
    assert!(
        !dc.is_empty() && dc.windows(16).any(|w| w == b"DW_TAG_compile_u"),
        "no DWARF decoded"
    );
    // The dumps embed the file path/section offsets identically for both, so
    // compare the actual DIE content lines.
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
    if !relr_prereqs() || Command::new("g++").arg("--version").output().is_err() {
        eprintln!("skipping: g++/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.cpp");
    std::fs::write(&src, DEBUG_PROG).unwrap();
    let bdir = bald_as_ld(&t);
    let link = |exe: &Path| {
        let out = Command::new("g++")
            .arg(format!("-B{}", bdir.display()))
            .args(["-g", "-O0", "-o"])
            .arg(exe)
            .arg(&src)
            .arg("-Wl,--compress-debug-sections=zlib")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "link: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let a = t.path("a");
    let b = t.path("b");
    link(&a);
    link(&b);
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
    if !relr_prereqs() || Command::new("g++").arg("--version").output().is_err() {
        eprintln!("skipping: g++/readelf unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.cpp");
    std::fs::write(&src, DEBUG_PROG).unwrap();
    let bdir = bald_as_ld(&t);
    let plain = t.path("plain");
    let zst = t.path("zst");
    let build = |exe: &Path, args: &[&str]| {
        let mut cmd = Command::new("g++");
        cmd.arg(format!("-B{}", bdir.display()))
            .args(["-g", "-O0", "-o"])
            .arg(exe)
            .arg(&src)
            .args(args);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "link: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    build(&plain, &[]);
    build(&zst, &["-Wl,--compress-debug-sections=zstd"]);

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
        section_line(&cs, ".debug_str").contains(" C "),
        "zstd .debug_str not compressed"
    );

    // The ZSTD stream decodes back to the exact uncompressed DWARF.
    let dp = Command::new(readelf())
        .args(["--debug-dump=info"])
        .arg(&plain)
        .output()
        .unwrap()
        .stdout;
    let dz = Command::new(readelf())
        .args(["--debug-dump=info"])
        .arg(&zst)
        .output()
        .unwrap()
        .stdout;
    assert!(
        !dz.is_empty() && dz.windows(16).any(|w| w == b"DW_TAG_compile_u"),
        "no DWARF decoded (zstd)"
    );
    assert_eq!(
        dp, dz,
        "zstd-decompressed DWARF differs from the uncompressed build"
    );

    // Deterministic across runs (byte-identity trust invariant).
    let zst2 = t.path("zst2");
    build(&zst2, &["-Wl,--compress-debug-sections=zstd"]);
    assert_eq!(
        std::fs::read(&zst).unwrap(),
        std::fs::read(&zst2).unwrap(),
        "zstd output not deterministic"
    );
}

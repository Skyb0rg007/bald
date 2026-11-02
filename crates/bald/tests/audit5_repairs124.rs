//! Round-5 audit of the round-1, round-2 and round-4 repairs: neighbouring
//! cases the repairs left behind, reduced to self-contained reproducers.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, readobj, run};
use std::path::{Path, PathBuf};
use std::process::Command;

/// DLL names of an image's import descriptors, in directory order.
fn imported_dlls(image: &Path) -> Vec<String> {
    readobj(&["--coff-imports"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(str::to_string)
        .collect()
}

/// A short-format (LLVM / MSVC `lib.exe`) import library for `dll`.
fn short_import_library(t: &P, dll: &str, export: &str, archive: &str) -> PathBuf {
    let def = t.path(&format!("{dll}.def"));
    std::fs::write(&def, format!("LIBRARY {dll}.dll\nEXPORTS\n{export}\n")).unwrap();
    let library = t.path(archive);
    run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(&def).arg("-l").arg(&library));
    library
}

/// Severity: runtime. Input: compiler-generated (MinGW gcc programs linked
/// against short-format import libraries: MSVC `lib.exe`/`llvm-lib`
/// `.lib` files shipped by Windows SDKs and vendor DLLs, or `llvm-dlltool`
/// output; seen with `x86_64-w64-mingw32-gcc m.o libzzz.lib libaaa.lib`
/// for zeta.dll/alpha.dll, whose DllMain order under Wine flips).
/// GNU ld's default PE script collects every `.idata$N` input with
/// `SORT(*)(.idata$N)`, and the import descriptors bfd synthesizes for
/// short-import (ILF) members are archive members like any other, so GNU ld
/// 2.44 orders the import directory by archive path: `libaaa.dll.a`
/// (zeta.dll) before `libzzz.dll.a` (alpha.dll) whatever their command-line
/// order, also when a dlltool-style (long-format) library sits between
/// them. The round-4 repair (bald-pe-section-order) applies that archive
/// order only to long-format members; as `x86_64-w64-mingw32-ld`, bald still
/// orders descriptors for short-format libraries by library discovery
/// (bald-pe-write-symbols `imports.rs`: "Descriptor order follows library
/// discovery"), so alpha.dll is imported, loaded and initialised first.
/// (LLD 23's MinGW mode keeps command-line order for these, and bald's
/// ld.lld personality matches it.)
#[test]
fn gnu_short_import_descriptors_follow_archive_name_order() {
    if !has("llvm-mc") || !has("llvm-readobj") || !has("llvm-dlltool") {
        eprintln!("skipping: llvm-mc, llvm-readobj or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let zeta = short_import_library(&t, "zeta", "zeta_v", "libaaa.dll.a");
    let alpha = short_import_library(&t, "alpha", "alpha_v", "libzzz.dll.a");
    let object =
        t.assemble("start", "x86_64-w64-mingw32", ".text\n.globl start\nstart:\ncallq zeta_v\ncallq alpha_v\nretq\n");
    let link = std::os::unix::fs::symlink(bald_executable(), t.path("x86_64-w64-mingw32-ld"));
    link.unwrap();
    for (out, libraries) in [("one.exe", [&alpha, &zeta]), ("two.exe", [&zeta, &alpha])] {
        let image = t.path(out);
        run(Command::new(t.path("x86_64-w64-mingw32-ld"))
            .env("BALD_CACHE", "0")
            .args(["-m", "i386pep", "-e", "start", "-o"])
            .arg(&image)
            .arg(&object)
            .args(libraries));
        // GNU ld 2.44: zeta.dll (libaaa.dll.a) first for both orders.
        assert_eq!(
            imported_dlls(&image),
            ["zeta.dll", "alpha.dll"],
            "GNU ld sorts short-import descriptors by archive name ({out})"
        );
    }
    // Retained non-UTF8 path spellings must sort by their native bytes too.
    use std::os::unix::ffi::OsStringExt;
    let native = alpha.parent().unwrap().join(std::ffi::OsString::from_vec(b"\xffalpha.a".to_vec()));
    std::fs::rename(&alpha, &native).unwrap();
    let image = t.path("native.exe");
    run(Command::new(t.path("x86_64-w64-mingw32-ld"))
        .env("BALD_CACHE", "0")
        .args(["-e", "start", "-o"])
        .arg(&image)
        .arg(&object)
        .arg(&native)
        .arg(&zeta));
    assert_eq!(imported_dlls(&image), ["zeta.dll", "alpha.dll"]);
}

#[test]
fn gnu_mixed_import_descriptors_follow_archive_name_order() {
    if !has("llvm-mc") || !has("llvm-readobj") || !has("llvm-dlltool") {
        eprintln!("skipping: llvm-mc, llvm-readobj or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let zeta = short_import_library(&t, "zeta", "zeta_v", "libaaa.dll.a");
    let alpha = short_import_library(&t, "alpha", "alpha_v", "libzzz.dll.a");
    std::os::unix::fs::symlink(bald_executable(), t.path("x86_64-w64-mingw32-ld")).unwrap();
    let linker = t.path("x86_64-w64-mingw32-ld");
    let beta_object = t.assemble(
        "beta",
        "x86_64-w64-mingw32",
        ".text\n.def beta_v; .scl 2; .type 32; .endef\n.globl beta_v\nbeta_v:\nretq\n",
    );
    let beta = t.path("libmmm.dll.a");
    run(Command::new(&linker)
        .env("BALD_CACHE", "0")
        .args(["--shared", "-e0", "-o"])
        .arg(t.path("beta.dll"))
        .arg("--out-implib")
        .arg(&beta)
        .arg(&beta_object));
    let object = t.assemble(
        "start",
        "x86_64-w64-mingw32",
        ".text\n.globl start\nstart:\ncallq zeta_v\ncallq alpha_v\ncallq beta_v\nretq\n",
    );
    for (out, libraries) in [("one.exe", [&alpha, &beta, &zeta]), ("two.exe", [&zeta, &beta, &alpha])] {
        let image = t.path(out);
        run(Command::new(&linker)
            .env("BALD_CACHE", "0")
            .args(["-e", "start", "-o"])
            .arg(&image)
            .arg(&object)
            .args(libraries));
        assert_eq!(imported_dlls(&image), ["zeta.dll", "beta.dll", "alpha.dll"]);
    }
}

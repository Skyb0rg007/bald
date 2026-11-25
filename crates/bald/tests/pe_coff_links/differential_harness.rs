#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, pe_command, run};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Compile C `source` (written to `name`) with clang for `target`.
fn cc(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// Link with `linker` (lld-link) as a console program entered at `mainCRTStartup`.
fn lld_link(linker: &Path, out: &Path, args: &[&str], inputs: &[&Path]) -> Output {
    Command::new(linker)
        .args(["/nologo", "/nodefaultlib", "/subsystem:console", "/entry:mainCRTStartup"])
        .arg(format!("/out:{}", out.display()))
        .args(args)
        .args(inputs)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Exit code of a PE image under Wine (`None` without Wine).
fn exit_code(image: &Path) -> Option<Option<i32>> {
    let mut command = pe_command(image)?;
    Some(command.output().unwrap().status.code())
}

const MSVC: &str = "x86_64-pc-windows-msvc";

/// LLD 23 (and LLD 18) link it: the bitcode `selectany` copy is not prevailing
/// beside the native definition, which every reference binds to (the program
/// exits 101), whether the native object comes before or after the bitcode one or
/// from an archive.
#[test]
fn lld_link_lto_selectany_data_yields_to_a_native_definition() {
    if !has("clang") || !has("llvm-dlltool") {
        eprintln!("skipping: clang or llvm-dlltool missing");
        return;
    }
    let lld = reference_lld_path(Flavor::LldLink);
    if !lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool missing");
        return;
    };
    let main = cc(
        &t,
        MSVC,
        "main.c",
        "extern int s[];\n__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess(s[0]); }\n",
        &[],
    );
    let sections = ["-ffunction-sections", "-fdata-sections"];
    let native = cc(&t, MSVC, "native.c", "int s[1] = {101};\n", &sections);
    let bald = bald_as(&t, "lld-link");
    for lto in ["-flto=thin", "-flto"] {
        let bitcode = cc(
            &t,
            MSVC,
            &format!("selectany{}.c", lto.len()),
            "__declspec(selectany) int s[1] = {102};\n",
            &[&sections[..], &[lto]].concat(),
        );
        for (order, inputs) in [("native first", [&native, &bitcode]), ("bitcode first", [&bitcode, &native])] {
            let mut codes = Vec::new();
            for (linker, who) in [(&lld, "LLD"), (&bald, "bald")] {
                let image = t.path(&format!("{who}{}{}.exe", lto.len(), order.len()));
                let output = lld_link(linker, &image, &[], &[&main, inputs[0], inputs[1], &kernel32]);
                assert!(
                    output.status.success(),
                    "{lto}, {order}: {who} links the bitcode selectany copy beside the native definition: {}",
                    stderr(&output)
                );
                codes.push(exit_code(&image));
            }
            if let [Some(reference), Some(actual)] = &codes[..] {
                assert_eq!(
                    *reference,
                    Some(if order == "native first" { 101 } else { 102 }),
                    "{lto}, {order}: LLD keeps the first COMDAT for s"
                );
                assert_eq!(actual, reference, "{lto}, {order}: bald binds s to the native definition");
            }
        }
    }
}

/// LLD 23 (and LLD 18) let the bitcode weak definition replace the native
/// common, in either input order and with the common in an archive member:
/// every reference reads 102 and the program exits 102, as when both objects
/// are bitcode. With both objects native both linkers keep the common; with
/// both bitcode both take the weak definition.
#[test]
fn lld_lto_weak_data_definition_replaces_a_native_common() {
    if !has("clang") || !has("llvm-dlltool") {
        eprintln!("skipping: clang or llvm-dlltool missing");
        return;
    }
    let lld = reference_lld_path(Flavor::LldLink);
    if !lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool missing");
        return;
    };
    let main = cc(
        &t,
        MSVC,
        "main.c",
        "extern int s[];\n__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess(s[0]); }\n",
        &[],
    );
    let common = cc(&t, MSVC, "common.c", "int s[1];\nint *common_s(void) { return s; }\n", &["-fcommon"]);
    let bald = bald_as(&t, "lld-link");
    let mut wrong = Vec::new();
    for lto in ["-flto", "-flto=thin"] {
        let weak = cc(&t, MSVC, &format!("weak{}.c", lto.len()), "__attribute__((weak)) int s[1] = {102};\n", &[lto]);
        for (order, inputs) in [("common first", [&common, &weak]), ("weak first", [&weak, &common])] {
            let mut codes = Vec::new();
            for (linker, who) in [(&lld, "LLD"), (&bald, "bald")] {
                let image = t.path(&format!("w{who}{}{}.exe", lto.len(), order.len()));
                let output = lld_link(linker, &image, &[], &[&main, inputs[0], inputs[1], &kernel32]);
                assert!(output.status.success(), "{lto}, {order}: {who}: {}", stderr(&output));
                codes.push(exit_code(&image));
            }
            let [Some(reference), Some(actual)] = &codes[..] else {
                eprintln!("skipping: wine unavailable");
                return;
            };
            assert_eq!(*reference, Some(102), "{lto}, {order}: LLD takes the bitcode weak definition");
            if actual != reference {
                wrong.push(format!("{lto}, {order}: exit {actual:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "bald keeps the native common instead of the bitcode weak definition: {wrong:?}");
}

/// `lib.dll` (built by the reference lld-link, no entry point) exporting
/// `int t(void)` returning 7, and its import library `lib.lib`.
fn dll_exporting_t(t: &P, lld: &Path) -> PathBuf {
    let object = cc(t, MSVC, "lib.c", "__declspec(dllexport) int t(void) { return 7; }\n", &[]);
    let output = Command::new(lld)
        .args(["/nologo", "/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/out:{}", t.path("lib.dll").display()))
        .arg(format!("/implib:{}", t.path("lib.lib").display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "reference DLL: {}", stderr(&output));
    t.path("lib.lib")
}

/// LLD 23 loads the import member for `use.c`'s `__imp_t`; that member also
/// defines the jump thunk `t`, so the weak reference binds to it and `main`
/// calls the DLL (the program exits 7).
#[test]
fn lld_weak_reference_binds_to_an_import_thunk_another_object_loads() {
    if !has("clang") || !has("llvm-dlltool") {
        eprintln!("skipping: clang or llvm-dlltool missing");
        return;
    }
    let lld = reference_lld_path(Flavor::LldLink);
    if !lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool missing");
        return;
    };
    let lib = dll_exporting_t(&t, &lld);
    let main = cc(
        &t,
        MSVC,
        "main.c",
        "extern int t(void) __attribute__((weak));\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess(t ? t() : 1); }\n",
        &[],
    );
    let user = cc(&t, MSVC, "use.c", "__declspec(dllimport) int t(void);\nint use_t(void) { return t(); }\n", &[]);
    let bald = bald_as(&t, "lld-link");
    let mut codes = Vec::new();
    for (linker, who) in [(&lld, "LLD"), (&bald, "bald")] {
        let image = t.path(&format!("{who}.exe"));
        let output = lld_link(linker, &image, &[], &[&main, &lib, &user, &kernel32]);
        assert!(output.status.success(), "{who}: {}", stderr(&output));
        let Some(code) = exit_code(&image) else {
            eprintln!("skipping: wine unavailable");
            return;
        };
        codes.push(code);
    }
    assert_eq!(codes[0], Some(7), "LLD binds the weak reference to the DLL's thunk");
    assert_eq!(codes[1], codes[0], "bald leaves the weak reference null although the import member defines `t`");
}

/// LLD 23 defines `t` with the import thunk of the member `main`'s `__imp_t`
/// loads; the archive member, also loaded, holds only a weak external for `t`,
/// which does not replace a definition: `use.c` calls the DLL too (the program
/// exits 77).
#[test]
fn lld_archive_weak_definition_does_not_replace_an_import_thunk() {
    if !has("clang") || !has("llvm-dlltool") || !has("llvm-ar") {
        eprintln!("skipping: clang, llvm-ar or llvm-dlltool missing");
        return;
    }
    let lld = reference_lld_path(Flavor::LldLink);
    if !lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool missing");
        return;
    };
    let lib = dll_exporting_t(&t, &lld);
    let main = cc(
        &t,
        MSVC,
        "main.c",
        "__declspec(dllimport) int t(void);\nint use_t(void);\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess(t() * 10 + use_t()); }\n",
        &[],
    );
    let weak = cc(&t, MSVC, "fallback.c", "__attribute__((weak)) int t(void) { return 1; }\n", &[]);
    let fallback = t.path("fallback.lib");
    run(Command::new("llvm-ar").arg("rcs").arg(&fallback).arg(&weak));
    let user = cc(&t, MSVC, "use.c", "int t(void);\nint use_t(void) { return t(); }\n", &[]);
    let bald = bald_as(&t, "lld-link");
    let mut codes = Vec::new();
    for (linker, who) in [(&lld, "LLD"), (&bald, "bald")] {
        let image = t.path(&format!("{who}.exe"));
        let output = lld_link(linker, &image, &[], &[&main, &fallback, &lib, &user, &kernel32]);
        assert!(output.status.success(), "{who}: {}", stderr(&output));
        let Some(code) = exit_code(&image) else {
            eprintln!("skipping: wine unavailable");
            return;
        };
        codes.push(code);
    }
    assert_eq!(codes[0], Some(77), "LLD: every caller reaches the DLL's t");
    assert_eq!(codes[1], codes[0], "bald: the archive's weak default replaced the import thunk for plain callers");
}

/// LLD 23 has read the command line's weak definition of `s` before it loads
/// the bitcode member that references `s`, so that reference is satisfied and
/// `libsel.a`'s member stays lazy: `t()` returns 103.
#[test]
fn lld_mingw_weak_definition_keeps_a_selectany_archive_member_lazy() {
    if !has("clang") || !has("llvm-ar") || !has("x86_64-w64-mingw32-gcc") {
        eprintln!("skipping: clang, llvm-ar or the MinGW toolchain missing");
        return;
    }
    let ld_lld = reference_lld_path(Flavor::LdLld);
    if !ld_lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let target = "x86_64-w64-mingw32";
    let main = cc(&t, target, "main.c", "int t(void);\nint main(void) { return t(); }\n", &[]);
    let weak = cc(&t, target, "weak.c", "__attribute__((weak)) int s[1] = {103};\n", &[]);
    let bald = bald_as(&t, "ld.lld");
    let mut wrong = Vec::new();
    for lto in ["-flto", "-flto=thin"] {
        let selectany = cc(&t, target, "sel.c", "__declspec(selectany) int s[1] = {101};\n", &[lto]);
        let user = cc(&t, target, "use.c", "extern int s[];\nint t(void) { return s[0]; }\n", &[lto]);
        let (libsel, libuse) = (t.path("libsel.a"), t.path("libuse.a"));
        let _ = std::fs::remove_file(&libsel);
        let _ = std::fs::remove_file(&libuse);
        run(Command::new("llvm-ar").arg("rcs").arg(&libsel).arg(&selectany));
        run(Command::new("llvm-ar").arg("rcs").arg(&libuse).arg(&user));
        let mut codes = Vec::new();
        for (linker, who) in [(&ld_lld, "LLD"), (&bald, "bald")] {
            let image = t.path(&format!("{who}{}.exe", lto.len()));
            let output = Command::new("clang")
                .arg(format!("--target={target}"))
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", linker.display()))
                .args([&main, &libsel, &libuse, &weak])
                .arg("-o")
                .arg(&image)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert!(output.status.success(), "{lto} {who}: {}", stderr(&output));
            let Some(code) = exit_code(&image) else {
                eprintln!("skipping: wine unavailable");
                return;
            };
            codes.push(code);
        }
        assert_eq!(codes[0], Some(103), "{lto}: LLD keeps libsel.a lazy and binds s to the weak definition");
        if codes[1] != codes[0] {
            wrong.push(format!("{lto}: exit {:?}", codes[1]));
        }
    }
    assert!(wrong.is_empty(), "bald extracts the selectany member for the bitcode reference: {wrong:?}");
}

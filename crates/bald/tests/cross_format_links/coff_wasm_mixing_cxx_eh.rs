//! Round-37 COFF (lld-link, MinGW ld.lld) and Wasm native/bitcode mixing
//! fuzzing (exported classes, C++ EH, SEH, /GUARD:CF, TLS, delay-loaded
//! imports, /INCLUDE and /EXPORT of bitcode symbols): divergences from LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, pe_command, run};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory holding a symlink named `name` to bald.
fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Compile `source` (written to `name`) with clang++ for `target`.
fn cxx(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("clang++")
        .arg(format!("--target={target}"))
        .args(["-std=c++17", "-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// Exit code of a MinGW C++ program under Wine, with the directory holding
/// the MinGW runtime DLLs on `WINEPATH` (`None` when Wine is unavailable).
fn mingw_exit_code(image: &Path) -> Option<Option<i32>> {
    let mut command = pe_command(image)?;
    let dll = run(Command::new("x86_64-w64-mingw32-g++").arg("-print-file-name=libstdc++-6.dll"));
    if let Some(dir) = Path::new(dll.trim()).parent() {
        command.env("WINEPATH", dir);
    }
    Some(command.output().unwrap().status.code())
}

/// Severity: rejection. Input: compiler-generated (clang++ `-O1` for
/// `x86_64-w64-mingw32`: a native object that throws `struct X`, so it
/// defines the `_ZTI1X`/`_ZTS1X` type-info COMDATs, and an archive holding a
/// ThinLTO member and a full-LTO member that both `catch (X &)` and call the
/// same header inline function `g()`, the full-LTO member also calling a
/// function only the ThinLTO member defines; the `main` object is full LTO
/// and the C++ runtime is the default shared libstdc++; found by the
/// round-37 COFF mixing fuzzer, MinGW seed 9 (an exported class's inline
/// member `e1_c::g`), reduced by hand).
/// LLD 23 picks one prevailing copy of the inline function for the LTO
/// partitions and keeps it available to the full-LTO partition: the program
/// links and exits 22. bald refuses `undefined symbol _Z1gv referenced by
/// <x.exe.lto.obj>`: the native type-info COMDAT shared with the bitcode
/// makes it run its pre-codegen native/IR COMDAT selection
/// (`crates/bald-pe-driver-lto/src/comdat.rs`), which rejects the full-LTO
/// module's copy of `g` in favour of the earlier ThinLTO member's, yet the
/// ThinLTO backend does not keep that copy for the regular-LTO object. With
/// both members full LTO, with the members as plain objects, with a native
/// `main`, without the native `throw`, or with `-static`, bald links like
/// LLD.
#[test]
fn lld_mingw_lto_inline_function_shared_by_thin_and_full_archive_members_stays_defined() {
    if !has("clang++") || !has("llvm-ar") || !has("x86_64-w64-mingw32-g++") {
        eprintln!("skipping: clang++, llvm-ar or the MinGW toolchain missing");
        return;
    }
    let ld_lld = reference_lld_path(Flavor::LdLld);
    if !ld_lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let target = "x86_64-w64-mingw32";
    let native = cxx(&t, target, "t0.cpp", "struct X { const char *n; };\nvoid thr() { throw X{\"t0\"}; }\n", &[]);
    let thin = cxx(
        &t,
        target,
        "t2.cpp",
        "struct X { const char *n; };\nvoid thr();\n\
         __declspec(noinline) inline int g() { return 2; }\n\
         int k() { return 0; }\n\
         extern \"C\" int u2() { try { thr(); } catch (X &) { return g(); } return 0; }\n",
        &["-flto=thin"],
    );
    let full = cxx(
        &t,
        target,
        "t3.cpp",
        "struct X { const char *n; };\nvoid thr();\nint k();\n\
         __declspec(noinline) inline int g() { return 3; }\n\
         extern \"C\" int u3() { try { thr(); } catch (X &) { return g() + k(); } return 0; }\n",
        &["-flto"],
    );
    let main = cxx(
        &t,
        target,
        "main.cpp",
        "extern \"C\" int u2(); extern \"C\" int u3();\nint main() { return u2() * 10 + u3(); }\n",
        &["-flto"],
    );
    let archive = t.path("lib0.a");
    run(Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&thin).arg(&full));
    let bald = bald_as(&t, "ld.lld");
    let mut codes = Vec::new();
    for (linker, who) in [(&ld_lld, "ref"), (&bald, "bald")] {
        let image = t.path(&format!("{who}.exe"));
        let output = Command::new("clang++")
            .arg(format!("--target={target}"))
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", linker.display()))
            .args([&main, &native, &archive])
            .arg("-o")
            .arg(&image)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{who} refuses an inline function the ThinLTO and full-LTO members share: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        codes.push(mingw_exit_code(&image));
    }
    assert_eq!(codes[0], codes[1], "same exit code");
}

/// Standard output of a MinGW C++ program under Wine (`None` when Wine is
/// unavailable).
fn mingw_stdout(image: &Path) -> Option<String> {
    let mut command = pe_command(image)?;
    let dll = run(Command::new("x86_64-w64-mingw32-g++").arg("-print-file-name=libstdc++-6.dll"));
    if let Some(dir) = Path::new(dll.trim()).parent() {
        command.env("WINEPATH", dir);
    }
    Some(String::from_utf8_lossy(&command.output().unwrap().stdout).replace('\r', ""))
}

/// Severity: runtime. Input: compiler-generated (clang++ `-O1` for
/// `x86_64-w64-mingw32`: two archive members that both define the inline
/// variable `struct S { static inline Ctr m{...}; }` with a dynamic
/// initializer, the first `-flto=thin` (or `-flto`) and calling a function of
/// the second, native member from a thread-safe function-local static's
/// initializer (`static int o = k();`); default shared libstdc++; found by
/// the round-37 COFF mixing fuzzer, MinGW seed 50165 (with
/// `--export-all-symbols`, an exported class's constructor), reduced by
/// hand).
/// LLD 23 keeps the first copy of the inline variable's COMDAT (guard and
/// `.ctors` initializer), the ThinLTO member's, which is extracted first, so
/// the program prints `ctor m@t0`. bald keeps the later native member's copy
/// and runs its initializer (`ctor m@t3`). With `k()` called outside the
/// guarded initializer, with `-static`, with the native member as a plain
/// object, or for `x86_64-pc-windows-msvc` (lld-link), bald keeps the
/// bitcode copy like LLD. Likely `crates/bald-pe-driver-lto` (native/IR
/// COMDAT selection order of archive members).
#[test]
fn lld_mingw_lto_inline_variable_keeps_the_first_extracted_bitcode_copy() {
    if !has("clang++") || !has("llvm-ar") || !has("x86_64-w64-mingw32-g++") {
        eprintln!("skipping: clang++, llvm-ar or the MinGW toolchain missing");
        return;
    }
    let ld_lld = reference_lld_path(Flavor::LdLld);
    if !ld_lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let target = "x86_64-w64-mingw32";
    let header = "extern \"C\" int printf(const char*, ...);\n\
                  struct Ctr { const char *n; Ctr(const char *n) : n(n) { printf(\"ctor %s\\n\", n); } };\n";
    let mut outputs = Vec::new();
    for mode in ["-flto=thin", "-flto"] {
        let first = cxx(
            &t,
            target,
            "t0.cpp",
            &format!(
                "{header}int k();\nstruct S {{ static inline Ctr m{{\"m@t0\"}}; }};\n\
                 extern \"C\" int u0() {{ static int o = k(); return o; }}\n"
            ),
            &[mode],
        );
        let second = cxx(
            &t,
            target,
            "t3.cpp",
            &format!("{header}struct S {{ static inline Ctr m{{\"m@t3\"}}; }};\nint k() {{ return 0; }}\n"),
            &[],
        );
        let main = cxx(&t, target, "main.cpp", "extern \"C\" int u0();\nint main() { return u0(); }\n", &[]);
        let (l0, l1) = (t.path("l0.a"), t.path("l1.a"));
        let _ = std::fs::remove_file(&l0);
        let _ = std::fs::remove_file(&l1);
        run(Command::new("llvm-ar").arg("rcs").arg(&l0).arg(&first));
        run(Command::new("llvm-ar").arg("rcs").arg(&l1).arg(&second));
        let bald = bald_as(&t, "ld.lld");
        let mut got = Vec::new();
        for (linker, who) in [(&ld_lld, "ref"), (&bald, "bald")] {
            let image = t.path(&format!("{who}{mode}.exe"));
            let output = Command::new("clang++")
                .arg(format!("--target={target}"))
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", linker.display()))
                .args([&main, &l0, &l1])
                .arg("-o")
                .arg(&image)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert!(output.status.success(), "{mode} {who}: {}", String::from_utf8_lossy(&output.stderr));
            let Some(out) = mingw_stdout(&image) else {
                eprintln!("skipping: wine unavailable");
                return;
            };
            got.push(out);
        }
        assert_eq!(got[0], "ctor m@t0\n", "{mode}: LLD keeps the first extracted (bitcode) copy");
        outputs.push((mode, got));
    }
    for (mode, got) in outputs {
        assert_eq!(got[1], got[0], "{mode}: bald runs the same copy of the inline variable's initializer");
    }
}

/// Severity: wrong-output. Input: compiler-generated (clang C `-O1 -flto`
/// (or `-flto=thin`) for `x86_64-w64-mingw32`: a DLL whose object defines
/// `const char *e0(void)` and whose archive member declares it
/// `__declspec(dllimport)` and calls it (a header that marks the library's
/// own functions dllimport, which LLD answers with "locally defined symbol
/// imported"); found by the round-37 COFF mixing fuzzer, MinGW seed 50249
/// (an executable linked with `--export-all-symbols`), reduced by hand).
/// LLD 23 (and LLD 18) never auto-export `e0` here: the export table of the
/// DLL holds only `u1`, whether the inputs are native or bitcode and whether
/// the user is a plain object or an archive member. bald does the same in
/// every combination except the one where both definitions are bitcode and
/// the dllimport user comes from an archive: then it also exports `e0`
/// (likewise for an executable with `--export-all-symbols`), so the DLL's
/// export table and import library differ from LLD's. Likely the MinGW
/// auto-export candidate set after LTO (`crates/bald-pe-auto-export`,
/// `crates/bald-pe-driver-lto`).
#[test]
fn lld_mingw_lto_locally_imported_definition_is_not_auto_exported_from_an_archive_user() {
    if !has("clang") || !has("llvm-ar") || !has("llvm-readobj") || !has("x86_64-w64-mingw32-gcc") {
        eprintln!("skipping: clang, llvm-ar, llvm-readobj or the MinGW toolchain missing");
        return;
    }
    let ld_lld = reference_lld_path(Flavor::LdLld);
    if !ld_lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let target = "x86_64-w64-mingw32";
    let compile = |name: &str, source: &str| {
        let path = t.path(name);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("o");
        run(Command::new("clang")
            .arg(format!("--target={target}"))
            .args(["-O1", "-flto", "-c"])
            .arg(&path)
            .arg("-o")
            .arg(&object));
        object
    };
    let definition = compile("d1.c", "const char *e0(void) { return \"e0\"; }\n");
    let user = compile("d2.c", "__declspec(dllimport) const char *e0(void);\nconst char *u1(void) { return e0(); }\n");
    let archive = t.path("l.a");
    run(Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&user));
    let bald = bald_as(&t, "ld.lld");
    let mut exports = Vec::new();
    for (linker, who) in [(&ld_lld, "ref"), (&bald, "bald")] {
        let dll = t.path(&format!("{who}.dll"));
        let output = Command::new("clang")
            .arg(format!("--target={target}"))
            .args(["-shared", "-fuse-ld=lld"])
            .arg(format!("--ld-path={}", linker.display()))
            .arg(&definition)
            .arg(&archive)
            .arg("-Wl,-u,u1")
            .arg("-o")
            .arg(&dll)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        let table = run(Command::new("llvm-readobj").arg("--coff-exports").arg(&dll));
        let names: Vec<String> =
            table.lines().filter_map(|line| line.trim().strip_prefix("Name: ")).map(str::to_owned).collect();
        exports.push(names);
    }
    assert_eq!(exports[0], ["u1"], "LLD exports only u1");
    assert_eq!(exports[1], exports[0], "bald auto-exports the same names");
}

/// Severity: runtime. Input: compiler-generated (clang C `-O1` for
/// `x86_64-pc-windows-msvc` and `x86_64-w64-mingw32`: an archive member with
/// a strong `int e4 = 1;`, a `-flto=thin` archive member with a weak default
/// `__attribute__((weak)) int e4 = 2;` and its user, a `-flto=thin` main
/// object, and a native object with another weak default `e4 = 3`, linked as
/// `l1.a l2.a main.o native.o`; found by the round-37 COFF mixing fuzzer,
/// MSVC seed 50397 (`/export:e4,DATA`), reduced by hand).
/// LLD 23 (and LLD 18) extract the ThinLTO member for `u2`; its weak IR
/// definition of `e4` replaces the lazy archive symbol, so the strong member
/// is never extracted, the later native weak default is no duplicate, and the
/// program exits 2. bald extracts the strong member as well (MSVC runs its
/// static initializers) and the program exits 1. With the weak member full
/// LTO or native, with a native main object, without the native weak
/// default, or with weak functions instead of data, bald links like LLD.
/// Likely the COFF IR weak-definition bindings (`crates/bald-pe-lto-support`,
/// `crates/bald-pe-driver-lto/src/weak.rs`).
#[test]
fn lld_thin_lto_weak_data_definition_keeps_an_earlier_archive_strong_member_lazy() {
    if !has("clang") || !has("llvm-ar") || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-ar or llvm-dlltool missing");
        return;
    }
    let ld_lld = reference_lld_path(Flavor::LdLld);
    let lld_link = reference_lld_path(Flavor::LldLink);
    if !ld_lld.is_file() || !lld_link.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let mut wrong = Vec::new();
    for (target, flavor) in [("x86_64-pc-windows-msvc", "lld-link"), ("x86_64-w64-mingw32", "ld.lld")] {
        let compile = |name: &str, source: &str, flags: &[&str]| {
            let path = t.path(&format!("{target}-{name}"));
            std::fs::write(&path, source).unwrap();
            let object = path.with_extension("o");
            run(Command::new("clang")
                .arg(format!("--target={target}"))
                .args(["-O1", "-c"])
                .args(flags)
                .arg(&path)
                .arg("-o")
                .arg(&object));
            object
        };
        let strong = compile("s.c", "int e4 = 1;\n", &[]);
        let weak = compile(
            "w.c",
            "__attribute__((weak)) int e4 = 2;\nint u2(void) { return *(volatile int *)&e4; }\n",
            &["-flto=thin"],
        );
        let native = compile("n.c", "__attribute__((weak)) int e4 = 3;\n", &[]);
        let main = compile(
            "m.c",
            "int u2(void);\n__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
             void mainCRTStartup(void) { ExitProcess(u2()); }\n",
            &["-flto=thin"],
        );
        let (l1, l2) = (t.path(&format!("{target}-l1.a")), t.path(&format!("{target}-l2.a")));
        run(Command::new("llvm-ar").arg("rcs").arg(&l1).arg(&strong));
        run(Command::new("llvm-ar").arg("rcs").arg(&l2).arg(&weak));
        let bald = bald_as(&t, flavor);
        let reference = if flavor == "lld-link" { &lld_link } else { &ld_lld };
        let mut codes = Vec::new();
        for (linker, who) in [(reference, "ref"), (&bald, "bald")] {
            let image = t.path(&format!("{target}-{who}.exe"));
            let mut command = Command::new(linker);
            if flavor == "lld-link" {
                command
                    .args(["/nologo", "/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
                    .arg(format!("/out:{}", image.display()));
            } else {
                command.args(["-m", "i386pep", "--entry=mainCRTStartup", "--subsystem=console", "-o"]).arg(&image);
            }
            let output = command.args([&l1, &l2, &main, &native, &kernel32]).env("BALD_CACHE", "0").output().unwrap();
            assert!(output.status.success(), "{target} {who}: {}", String::from_utf8_lossy(&output.stderr));
            let Some(mut run_image) = pe_command(&image) else {
                eprintln!("skipping: wine unavailable");
                return;
            };
            codes.push(run_image.output().unwrap().status.code());
        }
        assert_eq!(codes[0], Some(2), "{target}: LLD binds the ThinLTO weak definition");
        if codes[1] != codes[0] {
            wrong.push(format!("{target}: LLD exits {:?}, bald exits {:?}", codes[0], codes[1]));
        }
    }
    assert!(wrong.is_empty(), "bald extracts the strong archive member:\n{}", wrong.join("\n"));
}

/// Severity: rejection. Input: compiler-generated (clang C `-O1 -g
/// -fdata-sections` for `x86_64-w64-mingw32`: an object defining an
/// unreferenced weak variable `__attribute__((weak)) const char *e5 = "w";`,
/// linked into an executable or DLL with `--gc-sections`; found by the
/// round-37 COFF mixing fuzzer, MinGW seed 50454 (a DLL built with `-g
/// --gc-sections --icf=all`), reduced by hand to an all-native link).
/// Clang describes the variable in `.debug_info` through an
/// `IMAGE_REL_AMD64_ADDR64` relocation against the weak external `e5`, whose
/// default `.weak.e5.default` lives in `.data$e5`. With nothing referencing
/// the variable, LLD 23 garbage-collects `.data$e5` and resolves the debug
/// relocation like any other reference into a discarded section: the link
/// succeeds. bald refuses `undefined symbol e5`. Without `-g`, without
/// `-fdata-sections`, without `--gc-sections`, for a weak function, or for
/// `x86_64-pc-windows-msvc` (`/debug /opt:ref`), bald links like LLD.
/// Likely the MinGW weak-external resolution of relocations from
/// non-allocated debug sections after GC (`crates/bald-pe-weak`).
#[test]
fn lld_mingw_debug_reference_to_a_collected_weak_variable_links() {
    if !has("clang") || !has("x86_64-w64-mingw32-gcc") {
        eprintln!("skipping: clang or the MinGW toolchain missing");
        return;
    }
    let ld_lld = reference_lld_path(Flavor::LdLld);
    if !ld_lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let target = "x86_64-w64-mingw32";
    let compile = |name: &str, source: &str, flags: &[&str]| {
        let path = t.path(name);
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("o");
        run(Command::new("clang")
            .arg(format!("--target={target}"))
            .args(["-O1", "-c"])
            .args(flags)
            .arg(&path)
            .arg("-o")
            .arg(&object));
        object
    };
    let weak = compile("a.c", "__attribute__((weak)) const char *e5 = \"w\";\n", &["-g", "-fdata-sections"]);
    let main = compile("m.c", "int main(void) { return 0; }\n", &[]);
    let bald = bald_as(&t, "ld.lld");
    for (linker, who) in [(&ld_lld, "ref"), (&bald, "bald")] {
        for shared in [false, true] {
            let image = t.path(&format!("{who}-{shared}.{}", if shared { "dll" } else { "exe" }));
            let mut command = Command::new("clang");
            command
                .arg(format!("--target={target}"))
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", linker.display()));
            if shared {
                command.arg("-shared").arg(&weak);
            } else {
                command.arg(&main).arg(&weak);
            }
            let output =
                command.arg("-Wl,--gc-sections").arg("-o").arg(&image).env("BALD_CACHE", "0").output().unwrap();
            assert!(
                output.status.success(),
                "{who} (shared={shared}) refuses a debug reference to a collected weak variable: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

/// Severity: rejection. Input: compiler-generated (clang++ `-O1` for
/// `x86_64-w64-mingw32`: a native object and two `-flto` (or `-flto=thin`)
/// archive members sharing a `__declspec(selectany)` variable, both members
/// defining the weak default `extern "C" __attribute__((weak)) const char
/// *e0()` and the dynamically initialized inline variable `inline int e5`,
/// only the second member using `e5`; the first member is extracted by
/// `-u e0`; found by the round-37 COFF mixing fuzzer, MinGW seed 50656,
/// reduced by hand).
/// LLD 23 links and runs the program (the later weak `e0` prevails, one copy
/// of `e5` is kept). bald refuses `undefined symbol e5` (`_ZGV2e5` with
/// ThinLTO) `referenced by <x.exe.lto.obj>`: once the shared native COMDAT
/// starts its pre-codegen native/IR COMDAT selection, it keeps the first
/// member's copy of `e5` and rejects the second's, while the first member,
/// whose weak `e0` loses to the later one (`fab3c07a2`), no longer provides
/// it. With a strong `e0`, without `-u e0`, without the native COMDAT, or
/// for `x86_64-pc-windows-msvc`, bald links like LLD. (Possibly one root
/// cause with
/// `lld_mingw_lto_inline_function_shared_by_thin_and_full_archive_members_stays_defined`:
/// a COMDAT copy the selection keeps is not kept by LTO.)
#[test]
fn lld_mingw_lto_inline_variable_of_a_weak_losing_member_stays_defined() {
    if !has("clang++") || !has("llvm-ar") || !has("x86_64-w64-mingw32-g++") {
        eprintln!("skipping: clang++, llvm-ar or the MinGW toolchain missing");
        return;
    }
    let ld_lld = reference_lld_path(Flavor::LdLld);
    if !ld_lld.is_file() {
        eprintln!("skipping: no reference LLD");
        return;
    }
    let t = P::new();
    let target = "x86_64-w64-mingw32";
    let member = |i: u32, uses: bool| {
        format!(
            "extern \"C\" __attribute__((weak)) const char *e0() {{ return \"e0@t{i}\"; }}\n\
             __declspec(selectany) const char *e1 = \"e1@t{i}\";\n\
             inline int e5 = *(volatile int *)&e5 + {i};\n{}",
            if uses { "extern \"C\" int u3() { return e5; }\n" } else { "" }
        )
    };
    let native = cxx(&t, target, "t1.cpp", "__declspec(selectany) const char *e1 = \"e1@t1\";\nint t1dummy;\n", &[]);
    let main = cxx(&t, target, "main.cpp", "extern \"C\" int u3();\nint main() { return u3(); }\n", &[]);
    let bald = bald_as(&t, "ld.lld");
    let mut wrong = Vec::new();
    for mode in ["-flto", "-flto=thin"] {
        let first = cxx(&t, target, "t2.cpp", &member(2, false), &[mode]);
        let second = cxx(&t, target, "t3.cpp", &member(3, true), &[mode]);
        let archive = t.path("lib0.a");
        let _ = std::fs::remove_file(&archive);
        run(Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&first).arg(&second));
        let mut codes = Vec::new();
        for (linker, who) in [(&ld_lld, "ref"), (&bald, "bald")] {
            let image = t.path(&format!("{who}{mode}.exe"));
            let output = Command::new("clang++")
                .arg(format!("--target={target}"))
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", linker.display()))
                .args([&main, &native, &archive])
                .arg("-Wl,-u,e0")
                .arg("-o")
                .arg(&image)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            if !output.status.success() {
                assert_eq!(who, "bald", "{mode}: the reference links: {}", String::from_utf8_lossy(&output.stderr));
                wrong.push(format!("{mode}: {}", String::from_utf8_lossy(&output.stderr)));
                continue;
            }
            codes.push(mingw_exit_code(&image));
        }
        if codes.len() == 2 && codes[0] != codes[1] {
            wrong.push(format!("{mode}: LLD exits {:?}, bald exits {:?}", codes[0], codes[1]));
        }
    }
    assert!(wrong.is_empty(), "bald drops the kept copy of the inline variable:\n{}", wrong.join("\n"));
}

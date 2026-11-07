//! Round-17 sweep of the COFF/PE repairs (COFF LTO selection, weak imports,
//! GNU member placement, MinGW `--Xlink` ordering): the round-14/15 COFF
//! resolution fuzzers re-run against the repaired binary, compared with LLD
//! 23 (lld-link, ld.lld's MinGW driver) and GNU ld 2.44 under Wine.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld, reference_lld_path};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, pe_command, run, stderr, tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(
        || PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"),
        PathBuf::from,
    )
}

/// The lld-link tools (clang, llvm-readobj, llvm-dlltool), or a skip message.
fn have_msvc() -> bool {
    if !tools() || !has("llvm-dlltool") {
        eprintln!("skipping: clang, llvm-readobj or llvm-dlltool missing");
        return false;
    }
    true
}

/// The GNU-personality tools (MinGW gcc/ar/dlltool, GNU ld 2.44), or a skip.
fn have_mingw() -> bool {
    for tool in ["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-ar", "x86_64-w64-mingw32-dlltool", "llvm-nm"] {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    if !gnu_ld().exists() {
        eprintln!("skipping: {} missing", gnu_ld().display());
        return false;
    }
    true
}

/// Compile `source` (written as `name`) with clang for x86-64 MSVC.
fn cc(t: &P, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// Compile `source` (written as `name`) with MinGW gcc into `<stem>.o`.
fn mingw_cc(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("x86_64-w64-mingw32-gcc").args(["-O1", "-c"]).arg(&path).arg("-o").arg(&object));
    object
}

/// `kernel32.lib` (llvm-dlltool) with `ExitProcess`, for the lld-link links.
fn kernel32_lib(t: &P) -> PathBuf {
    std::fs::write(t.path("k32.def"), "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    let lib = t.path("k32.lib");
    run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(t.path("k32.def")).arg("-l").arg(&lib));
    lib
}

/// `libk32.a` (GNU dlltool) with `ExitProcess`, in `dir`.
fn mingw_kernel32(t: &P, dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(t.path("k32.def"), "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    run(Command::new("x86_64-w64-mingw32-dlltool")
        .arg("-d")
        .arg(t.path("k32.def"))
        .arg("-l")
        .arg(dir.join("libk32.a")));
}

/// Exit status of `image` under Wine, if Wine runs.
fn exit_code(image: &Path) -> Option<i32> {
    pe_command(image).map(|mut command| command.output().unwrap().status.code().unwrap_or(-1))
}

/// Link with the reference lld-link and with bald as `lld-link` into
/// `<stem>.ref.exe` / `<stem>.bald.exe`, returning each image and output.
fn lld_link_both(t: &P, stem: &str, args: &[&Path]) -> [(PathBuf, Output); 2] {
    [(reference_lld(Flavor::LldLink), "ref"), (bald_as_lld_link(t.dir.path()), "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output = command
            .env("BALD_CACHE", "0")
            .current_dir(t.dir.path())
            .args(["/nodefaultlib", "/entry:mainCRTStartup", "/subsystem:console"])
            .args(args)
            .arg(format!("/out:{}", out.display()))
            .output()
            .unwrap();
        (out, output)
    })
}

/// Link `args` (run in the test directory) with GNU ld 2.44 and with bald
/// as `x86_64-w64-mingw32-ld` into `<stem>.<who>.exe`.
fn gnu_link_both(t: &P, stem: &str, args: &[&str]) -> [PathBuf; 2] {
    let link = t.path("x86_64-w64-mingw32-ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    [(Command::new(gnu_ld()), "ref"), (Command::new(&link), "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output =
            command.env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).arg("-o").arg(&out).output().unwrap();
        assert!(output.status.success(), "{who}: {}", stderr(&output));
        out
    })
}

/// Severity: rejection. Input: compiler-generated (clang C/C++: a function
/// defined out of line in a `-flto` translation unit and as an `extern "C"
/// inline` COMDAT copy in a native object, linked with `/FORCE:MULTIPLE` to
/// accept the duplicate).
/// Under `/FORCE:MULTIPLE` lld-link 23 warns about a duplicate and keeps the
/// first definition, whether the copies are COMDAT or not and whether they
/// come from bitcode or native objects: `main.obj o2.obj o1.obj` (or
/// `o1.lib`), with bitcode `o2.obj` defining `f4` (109) and native `o1.obj`
/// an `inline` `f4` plus the `d0` (112) `main` reads, links with "warning:
/// duplicate symbol: f4" and exits 221 (`d0 + f4()`) for bitcode first,
/// or 217 for native first.
/// bald accepts the same mix with `o2.obj` native, and the F1170/F2027
/// repairs (`forced_duplicates_keep_the_first_copy_across_ir_comdats`)
/// cover a bitcode COMDAT against a native plain copy; with the roles
/// exchanged (bitcode plain, native COMDAT) bald now fails the link:
/// "o1.obj: COMDAT section 4 has no external leader symbol" (ThinLTO too).
/// (Round-17 COFF fuzzer seeds 5026, 5059; i686 too, seed 8078.)
#[test]
fn forced_bitcode_definition_and_native_comdat_copy_link() {
    if !have_msvc() {
        return;
    }
    let t = P::new();
    let k32 = kernel32_lib(&t);
    let main = cc(
        &t,
        "main.c",
        "extern int d0; int f4(void);\n__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess(d0 + f4()); }\n",
        &[],
    );
    let o1 = cc(
        &t,
        "o1.cpp",
        "extern \"C\" {\n__attribute__((noinline)) inline int f4(void) { return 105; }\n\
         static int (*volatile keep)(void) = f4;\nint use_o1(void) { return keep(); }\nint d0 = 112;\n}\n",
        &[],
    );
    for lto in ["-flto", "-flto=thin"] {
        let o2 = cc(&t, "o2.c", "int f4(void) { return 109; }\n", &[lto]);
        for (order, expected_exit) in [([&o2, &o1], 221), ([&o1, &o2], 217)] {
            let force = Path::new("/force:multiple");
            let args = [force, &main, order[0], order[1], &k32];
            let [(reference, ref_out), (bald, bald_out)] = lld_link_both(&t, "forced", &args);
            assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
            assert!(
                bald_out.status.success(),
                "{lto} {:?}: bald rejects the /FORCE:MULTIPLE link lld-link accepts: {}",
                order.map(|p| p.file_name().unwrap()),
                stderr(&bald_out)
            );
            if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
                assert_eq!(expected, expected_exit, "{lto}: the reference keeps the first copy");
                assert_eq!(actual, expected, "which f4 runs");
            }
        }
    }
}

/// Severity: rejection. Input: compiler-generated (clang C: an optional
/// hook tested with `if (hook)` through a weak declaration in a native
/// object, with its weak default definition in a `-flto` translation unit).
/// A weak definition in an LLVM bitcode module is an ordinary (weak)
/// definition, not a COFF weak external with its own `.weak.*.default`
/// fallback, so it does not collide with another object's weak external:
/// lld-link 23 links native `main.obj` (`int hook(void)
/// __attribute__((weak))`, `extern int d0 __attribute__((weak))`) with
/// bitcode `o.obj` defining both weakly (`return 5`, `= 4`) and exits 45
/// (`d0 * 10 + hook()`), with `-flto` and `-flto=thin`. bald applies the
/// native rule for two COFF weak externals with different fallbacks to the
/// bitcode definition and fails: "duplicate symbol: hook" (and `d0`,
/// "defined at <bald.exe.lto.obj>"). (With `o.obj` native both linkers
/// report the duplicate; with `main.obj` bitcode too both link.) (Round-17
/// COFF fuzzer seeds 5080, 5122, 8019; filtered as "1001" by round 14.)
#[test]
fn native_weak_reference_and_bitcode_weak_default_link() {
    if !have_msvc() {
        return;
    }
    let t = P::new();
    let k32 = kernel32_lib(&t);
    let main = cc(
        &t,
        "main.c",
        "extern int d0 __attribute__((weak)); int hook(void) __attribute__((weak));\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess((&d0 ? d0 : 1) * 10 + (hook ? hook() : 1)); }\n",
        &[],
    );
    for lto in ["-flto", "-flto=thin"] {
        let o = cc(
            &t,
            "o.c",
            "__attribute__((weak)) int d0 = 4;\n__attribute__((weak)) int hook(void) { return 5; }\n",
            &[lto],
        );
        let [(reference, ref_out), (bald, bald_out)] = lld_link_both(&t, "weak", &[&main, &o, &k32]);
        assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
        assert!(bald_out.status.success(), "{lto}: bald rejects what lld-link links: {}", stderr(&bald_out));
        if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
            assert_eq!(expected, 45);
            assert_eq!(actual, expected, "{lto}: the weak defaults main sees");
        }
    }
}

/// Severity: runtime. Input: compiler-generated (MinGW gcc C with
/// `.CRT$XCU` initializers, as mingw-w64's CRT runs them; two static
/// libraries linked as a group, or the first repeated after the second, as
/// libtool and MinGW's own default library list do).
/// GNU ld's default PE script places input sections in the order the files
/// were loaded, and an archive member is loaded when an archive scan
/// extracts it: `m2.o --start-group -la -lb --end-group`, where `m2.o`
/// calls `f0` from `libb.a(b.o)`, which calls `g` from `liba.a(a.o)`, loads
/// `b.o` on the first pass and `a.o` on the rescan, so `.data` holds
/// `data_b` then `data_a` and `b`'s initializer runs before `a`'s (`m2.o`
/// records 2 then 1: exit 211). `m2.o -la -lb -la` and `-( liba.a libb.a
/// -)` behave the same. bald's GNU member-placement repair (93ed2f366)
/// sorts the objects by their archive's command-line rank instead, so
/// `a.o`, from the earlier `-la`, comes first: `data_a` before `data_b` and
/// exit 121, the initializers (C++ constructors alike) running in the
/// other order. (Round-17 MinGW fuzzer seed 7105.)
#[test]
fn gnu_members_extracted_on_a_rescan_follow_load_order() {
    if !have_mingw() {
        return;
    }
    let t = P::new();
    mingw_kernel32(&t, t.dir.path());
    mingw_cc(
        &t,
        "m2.c",
        "typedef void (*fp)(void);\n\
         __attribute__((section(\".CRT$XCA\"), used)) fp xc_a[1] = {0};\n\
         __attribute__((section(\".CRT$XCZ\"), used)) fp xc_z[1] = {0};\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int f0(void); int trace;\n\
         void start(void) {\n\
           char *volatile a = (char *)(xc_a + 1); char *volatile z = (char *)xc_z;\n\
           for (; a < z; a += sizeof(fp)) { fp f = *(fp *)a; if (f) f(); }\n\
           ExitProcess(trace * 10 + f0());\n\
         }\n",
    );
    let a = mingw_cc(
        &t,
        "a.c",
        "extern int trace; int data_a = 1;\nint g(void) { return 1; }\n\
         static void ca(void) { trace = trace * 10 + 1; }\n\
         __attribute__((section(\".CRT$XCU\"), used)) static void (*pa)(void) = ca;\n",
    );
    let b = mingw_cc(
        &t,
        "b.c",
        "extern int trace; int data_b = 2; int g(void);\nint f0(void) { return g(); }\n\
         static void cb(void) { trace = trace * 10 + 2; }\n\
         __attribute__((section(\".CRT$XCU\"), used)) static void (*pb)(void) = cb;\n",
    );
    run(Command::new("x86_64-w64-mingw32-ar").arg("rcs").arg(t.path("liba.a")).arg(&a));
    run(Command::new("x86_64-w64-mingw32-ar").arg("rcs").arg(t.path("libb.a")).arg(&b));
    let data_order = |image: &Path| {
        run(Command::new("llvm-nm").arg("-n").arg(image))
            .lines()
            .filter_map(|line| line.split_whitespace().last())
            .filter(|name| name.starts_with("data_"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    for libraries in [&["--start-group", "-la", "-lb", "--end-group"][..], &["-la", "-lb", "-la"]] {
        let mut args = vec!["-e", "start", "-L.", "m2.o"];
        args.extend(libraries);
        args.push("-lk32");
        let [reference, bald] = gnu_link_both(&t, "group", &args);
        assert_eq!(data_order(&reference), ["data_b", "data_a"], "GNU ld 2.44 lays members out in load order");
        assert_eq!(data_order(&bald), data_order(&reference), "{libraries:?}: .data input order");
        if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
            assert_eq!(expected, 211);
            assert_eq!(actual, expected, "{libraries:?}: initializer order");
        }
    }
}

/// Severity: runtime. Input: compiler-generated (MinGW gcc C: a
/// `__attribute__((weak))` default of a function a DLL exports, the DLL
/// linked directly by name, as `-lfoo` finds `foo.dll` when no import
/// library exists).
/// GNU ld 2.44 treats a COFF weak external as an undefined weak symbol
/// until the end of the link, so a definition a DLL supplies replaces the
/// weak default wherever the objects sit: `mm.o w.o -ldl` (or `mm.o -ldl
/// w.o`), with `-ldl` resolving to `dl.dll` (exporting `f2` returning 9)
/// and `w.o` defining `g` and a weak `f2` returning 2, imports `f2` from
/// dl.dll and exits 91 (`f2() * 10 + g()`). bald does the same through an
/// import library (`libdl.dll.a`, exit 91), but with the DLL itself on the
/// command line or found by `-l` it keeps the weak default: dl.dll is not
/// imported and the program exits 21.
#[test]
fn gnu_direct_dll_export_replaces_a_weak_default() {
    if !have_mingw() {
        return;
    }
    let t = P::new();
    let dll_dir = t.path("dlls");
    mingw_kernel32(&t, &dll_dir);
    let dll = mingw_cc(&t, "dll.c", "__declspec(dllexport) int f2(void) { return 9; }\n");
    run(Command::new(gnu_ld()).arg("--shared").arg(&dll).arg("-o").arg(dll_dir.join("dl.dll")));
    // Runtime DLL lookup starts beside the executable; linking still searches -Ldlls.
    std::fs::copy(dll_dir.join("dl.dll"), t.path("dl.dll")).unwrap();
    mingw_cc(
        &t,
        "mm.c",
        "int f2(void); int g(void);\n__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) { ExitProcess(f2() * 10 + g()); }\n",
    );
    mingw_cc(&t, "w.c", "__attribute__((weak)) int f2(void) { return 2; }\nint g(void) { return 1; }\n");
    for objects in [["mm.o", "w.o", "-ldl"], ["mm.o", "-ldl", "w.o"]] {
        let mut args = vec!["-e", "mainCRTStartup", "-Ldlls"];
        args.extend(objects);
        args.push("-lk32");
        let [reference, bald] = gnu_link_both(&t, "direct", &args);
        let imports_dl =
            |image: &Path| run(Command::new("llvm-readobj").arg("--coff-imports").arg(image)).contains("dl.dll");
        assert!(imports_dl(&reference), "GNU ld imports f2 from dl.dll");
        assert!(imports_dl(&bald), "{objects:?}: bald keeps w.o's weak f2 instead of dl.dll's export");
        if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
            assert_eq!(expected, 91);
            assert_eq!(actual, expected, "{objects:?}: which f2 runs");
        }
    }
}

/// Severity: rejection. Input: compiler-generated (clang MinGW objects
/// linked by ld.lld's MinGW driver with `-Wl,--Xlink=...`).
/// LLD 23's MinGW driver appends each `--Xlink` value verbatim to the
/// lld-link command line, which parses it like any other lld-link
/// argument: an input file (`--Xlink=extra.o` links `extra.o`) or an
/// lld-link option such as `-mllvm:<llvm-option>`. bald's repair that
/// moves `--Xlink` values after the translated options (db42e70a1) applies
/// them only through its slash-option handler and fails anything else:
/// "unknown --Xlink argument: extra.o" and "unknown --Xlink argument:
/// /mllvm:-time-passes", although bald accepts `extra.o` and
/// `-mllvm:-time-passes` as `lld-link` arguments.
#[test]
fn xlink_passes_inputs_and_unhandled_lld_link_options_through() {
    if !tools() {
        eprintln!("skipping: clang or llvm-readobj missing");
        return;
    }
    let t = P::new();
    for (name, source) in
        [("m.c", "int e3(void);\nint e1(void) { return e3(); }\n"), ("extra.c", "int e3(void) { return 3; }\n")]
    {
        std::fs::write(t.path(name), source).unwrap();
        run(Command::new("clang")
            .args(["--target=x86_64-w64-mingw32", "-O1", "-c", name, "-o"])
            .arg(name.replace(".c", ".o"))
            .current_dir(t.dir.path()));
    }
    let link = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    for (extra, objects) in [("--Xlink=extra.o", &["m.o"][..]), ("--Xlink=-mllvm:-time-passes", &["m.o", "extra.o"])] {
        let [reference, bald] = [reference_lld_path(Flavor::LdLld), link.clone()].map(|program| {
            Command::new(program)
                .env("BALD_CACHE", "0")
                .current_dir(t.dir.path())
                .args(["-m", "i386pep", "-e", "e1", "-o", "x.exe"])
                .args(objects)
                .arg(extra)
                .output()
                .unwrap()
        });
        assert!(reference.status.success(), "reference: {}", stderr(&reference));
        assert!(bald.status.success(), "{extra}: bald rejects what LLD's MinGW driver passes on: {}", stderr(&bald));
    }
}

/// Severity: runtime. Input: compiler-generated (clang C: a static library
/// of weak defaults with a `.CRT$XCU` initializer, then a `-flto` static
/// library overriding the defaults with strong definitions).
/// lld-link resolves a reference against the archives in command-line
/// order and loads the first member whose index defines the name, a weak
/// (COFF weak external) definition included: `main.obj l0.lib l1.lib`,
/// where `main.obj` calls `f3` and `f2`, `l0.lib(o3.obj)` holds a weak
/// `f3` (5) and an initializer adding 100 to `trace`, and `l1.lib(o0.obj)`
/// defines strong `f3` (10) and `f2` (20), loads `o3.obj` for `f3` and then
/// `o0.obj` for `f2`; the strong `f3` wins and the initializer runs: exit
/// 130 (`trace + f3() + f2()`). bald does so when `o0.obj` is native, but
/// with `o0.obj` bitcode (`-flto`, `-flto=thin`) it never loads `o3.obj`,
/// so the library's initializer (and anything else only `o3.obj` brings)
/// is missing: exit 30. ld.lld's MinGW driver (`main.o -ll0 -ll1`) shows
/// the same. (Round-17 COFF fuzzer seed 5048.)
#[test]
fn earlier_weak_archive_member_loads_before_a_later_bitcode_definition() {
    if !have_msvc() {
        return;
    }
    let t = P::new();
    let k32 = kernel32_lib(&t);
    let main = cc(
        &t,
        "main.c",
        "#pragma section(\".CRT$XCA\", read)\n#pragma section(\".CRT$XCZ\", read)\n\
         typedef void (*fp)(void);\n\
         __declspec(allocate(\".CRT$XCA\")) fp xc_a[1] = {0};\n\
         __declspec(allocate(\".CRT$XCZ\")) fp xc_z[1] = {0};\n\
         int f3(void); int f2(void); int trace;\n\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         void mainCRTStartup(void) {\n\
           char *volatile a = (char *)(xc_a + 1); char *volatile z = (char *)xc_z;\n\
           for (; a < z; a += sizeof(fp)) { fp f = *(fp *)a; if (f) f(); }\n\
           ExitProcess(trace + f3() + f2());\n\
         }\n",
        &[],
    );
    let o3 = cc(
        &t,
        "o3.c",
        "#pragma section(\".CRT$XCU\", read)\nextern int trace;\n\
         __attribute__((weak)) int f3(void) { return 5; }\n\
         static void init3(void) { trace += 100; }\n\
         __declspec(allocate(\".CRT$XCU\")) void (*p3)(void) = init3;\n",
        &[],
    );
    let l0 = t.llvm_lib("l0.lib", &[&o3]);
    for lto in ["-flto", "-flto=thin"] {
        let o0 = cc(&t, "o0.c", "int f2(void) { return 20; }\nint f3(void) { return 10; }\n", &[lto]);
        let _ = std::fs::remove_file(t.path("l1.lib"));
        let l1 = t.llvm_lib("l1.lib", &[&o0]);
        let [(reference, ref_out), (bald, bald_out)] = lld_link_both(&t, "order", &[&main, &l0, &l1, &k32]);
        assert!(ref_out.status.success(), "reference: {}", stderr(&ref_out));
        assert!(bald_out.status.success(), "bald: {}", stderr(&bald_out));
        if let (Some(expected), Some(actual)) = (exit_code(&reference), exit_code(&bald)) {
            assert_eq!(expected, 130);
            assert_eq!(actual, expected, "{lto}: l0.lib(o3.obj) and its initializer must be loaded");
        }
    }
}

//! Round-35 sweep of the latest non-ELF repairs (MinGW auto-export of LTO
//! weak definitions, GNU PE auto-export filters): neighbours that diverge
//! from LLD 23 and GNU ld 2.44.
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

/// The names in a DLL's export table, sorted.
fn exports(dll: &Path) -> Vec<String> {
    let text = run(Command::new("llvm-readobj").arg("--coff-exports").arg(dll));
    let mut names: Vec<String> =
        text.lines().filter_map(|line| line.trim().strip_prefix("Name: ")).map(str::to_owned).collect();
    names.sort();
    names
}

fn mingw_clang(t: &P, linker: &Path, args: &[&str]) {
    let mut command = Command::new("clang");
    command.current_dir(t.path(""));
    if let Some(sysroot) = std::env::var_os("BALD_A34_MINGW_SYSROOT") {
        command.arg("--sysroot").arg(sysroot);
        let gcc = run(Command::new("x86_64-w64-mingw32-gcc").arg("-print-libgcc-file-name"));
        let library = PathBuf::from(gcc.trim());
        assert!(library.is_file(), "configured MinGW GCC must locate libgcc");
        command.arg("-L").arg(library.parent().unwrap());
    }
    run(command
        .arg("--target=x86_64-w64-mingw32")
        .arg("-fuse-ld=lld")
        .arg(format!("--ld-path={}", linker.display()))
        .args(args)
        .env("BALD_CACHE", "0"));
}

/// Severity: wrong-output. Input: compiler-generated (clang `-flto` /
/// `-flto=thin` for MinGW: a DLL source with ordinary definitions and C
/// weak aliases of them, `int alias_fn(int) __attribute__((weak,
/// alias("impl")));` and `extern int walias __attribute__((weak,
/// alias("sval")));`, the libc-style "weak alias" idiom, nothing marked
/// `dllexport`; found probing the a7150cf50 repair).
/// LLD 23 (MinGW, x86-64 and i686, full and thin LTO) auto-exports `impl`,
/// `sval` and the source weak definition `hook`, but neither weak alias,
/// exactly as for the native build. bald also exports `alias_fn` and
/// `walias` (and puts them in the import library): a7150cf50 made
/// `CoffObject::lto_weak_definition` treat every weak external of an
/// LTO-generated object whose target is defined as an auto-exported
/// definition, but only a source weak definition (target
/// `.weak.hook.default.*`) is one in LLD; a weak alias names another
/// external. Before that repair bald matched LLD. Likely
/// `crates/bald-coff/src/lib.rs` (`lto_weak_definition`) /
/// `crates/bald-pe-write-exports/src/lib.rs` (`add_all_symbols`).
#[test]
fn lld_mingw_lto_weak_aliases_are_not_auto_exported() {
    if !has("clang") || !has("llvm-readobj") || !has("x86_64-w64-mingw32-gcc") {
        eprintln!("skipping: clang, llvm-readobj or the MinGW toolchain is unavailable");
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: no reference ld.lld");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("al.c"),
        "int impl(int x) { return x + 3; }\n\
         int alias_fn(int) __attribute__((weak, alias(\"impl\")));\n\
         int sval = 4;\n\
         extern int walias __attribute__((weak, alias(\"sval\")));\n\
         __attribute__((weak)) int hook(int x) { return x + 1; }\n",
    )
    .unwrap();
    let bald = bald_as(&t, "ld.lld");
    for mode in [None, Some("-flto"), Some("-flto=thin")] {
        let mut flags = vec!["-O1", "-c", "al.c", "-o", "al.o"];
        flags.extend(mode);
        mingw_clang(&t, &reference, &flags);
        for gc in [false, true] {
            let mut seen = Vec::new();
            for (linker, output) in [(&reference, "ref.dll"), (&bald, "bald.dll")] {
                let import = format!("-Wl,--out-implib,{output}.a");
                let mut flags = vec!["-shared", "-o", output, "al.o", import.as_str()];
                if gc {
                    flags.push("-Wl,--gc-sections");
                }
                mingw_clang(&t, linker, &flags);
                seen.push(exports(&t.path(output)));
                let import = run(Command::new("llvm-nm").arg(t.path(&format!("{output}.a"))));
                assert!(
                    !import.contains("alias_fn") && !import.contains("walias"),
                    "{mode:?} GC={gc}: {output} import library"
                );
            }
            let expected: &[&str] = if mode.is_some() { &["hook", "impl", "sval"] } else { &["impl", "sval"] };
            assert_eq!(seen[0], expected, "{mode:?} GC={gc}: LLD 23 does not auto-export weak aliases");
            assert_eq!(seen[1], seen[0], "{mode:?} GC={gc}: bald's export table (LLD 23's)");
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated (x86_64-w64-mingw32-gcc
/// 13 `-O2`, a two-file DLL where `a.c` reads `extern int counter;` defined
/// in `b.c`; GCC's default medium code model routes the access through a
/// global `.refptr.counter` pointer; found comparing MinGW GCC DLL builds
/// against GNU ld 2.44 while probing the a7150cf50 repair).
/// BFD's PE auto-export never exports names that start with `.` (section
/// labels and artificial symbols such as `.refptr.*` and `.weak.*`):
/// GNU ld 2.44 exports `bump counter`, with or without
/// `--export-all-symbols`, and so does LLD 23. bald's GNU personality also
/// exports `.refptr.counter` (and lists it in the import library): the
/// round-34 `gnu_allows` filter (dedf03700, replacing LLD's list that drops
/// every `.` name) only drops the `.weak.` prefix. `--output-def` then
/// writes `.refptr.counter @1 DATA`, which `x86_64-w64-mingw32-dlltool -d`
/// rejects (`Syntax error in def file`). Almost every MinGW GCC DLL
/// touching data from another object gets such a bogus export. Likely
/// `crates/bald-pe-auto-export/src/lib.rs` (`gnu_allows`).
#[test]
fn gnu_mingw_auto_export_skips_gcc_refptr_symbols() {
    if !has("x86_64-w64-mingw32-gcc") || !has("llvm-readobj") {
        eprintln!("skipping: the MinGW toolchain or llvm-readobj is unavailable");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("a.c"),
        "extern int counter;\nint bump(void) { return ++counter; }\n\
         int __stdcall DllMainCRTStartup(void *h, unsigned r, void *p) { return 1; }\n",
    )
    .unwrap();
    std::fs::write(t.path("b.c"), "int counter = 3;\n").unwrap();
    run(Command::new("x86_64-w64-mingw32-gcc").current_dir(t.path("")).args(["-O2", "-c", "a.c", "b.c"]));
    let reference = std::env::var_os("BALD_REFERENCE_MINGW_LD").map(PathBuf::from).unwrap_or_else(|| {
        let installed = PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld");
        if installed.is_file() { installed } else { PathBuf::from("x86_64-w64-mingw32-ld") }
    });
    assert!(
        Command::new(&reference).arg("--version").output().is_ok_and(|output| output.status.success()),
        "GNU MinGW reference linker must be available"
    );
    let bald = bald_as(&t, "x86_64-w64-mingw32-ld");
    for extra in [&[][..], &["--export-all-symbols"][..], &["--export-all-symbols", "--no-default-excludes"][..]] {
        let link = |linker: &Path, out: &str| {
            run(Command::new(linker)
                .current_dir(t.path(""))
                .args(["--shared", "-e", "DllMainCRTStartup"])
                .args(extra)
                .arg(format!("--output-def={out}.def"))
                .arg(format!("--out-implib={out}.a"))
                .args(["a.o", "b.o", "-o", out])
                .env("BALD_CACHE", "0"));
            if !extra.contains(&"--no-default-excludes") {
                run(Command::new("x86_64-w64-mingw32-dlltool").current_dir(t.path("")).args([
                    "-d",
                    &format!("{out}.def"),
                    "-l",
                    &format!("{out}.from-def.a"),
                ]));
                let import = run(Command::new("llvm-nm").arg(t.path(&format!("{out}.a"))));
                assert!(!import.contains(".refptr"), "artificial symbols are absent from the import library");
            }
            exports(&t.path(out))
        };
        let expected: &[&str] = if extra.contains(&"--no-default-excludes") {
            &[".refptr.counter", "DllMainCRTStartup", "bump", "counter"]
        } else {
            &["bump", "counter"]
        };
        assert_eq!(link(&reference, "ref.dll"), expected, "GNU ld 2.44 {extra:?}");
        assert_eq!(link(&bald, "bald.dll"), expected, "GNU ld 2.44 skips `.refptr.` names {extra:?}");
    }
}

/// Severity: runtime. Input: compiler-generated (clang C for
/// `x86_64-pc-windows-msvc`: a weak default hook,
/// `__attribute__((weak)) int hook(void) { return N; }` next to a
/// `int (*volatile refN)(void) = hook;` user (which names clang's
/// `.weak.hook.default.refN`), in three translation units `d1.c d2.c d3.c` linked in that order after `main.c`;
/// `d1` and `d3` are built with `-flto` (or `-flto=thin`), `d2` natively;
/// found by the round-35 re-run of the round-33 COFF native/bitcode mixing
/// fuzzer, msvc seed 3047, and reduced by hand).
/// LLD 23 lets a later bitcode weak definition replace an earlier one
/// (`SymbolTable::addRegular` replaces a weak `DefinedRegular`), and a
/// native weak external never displaces a bitcode definition, so `d3`'s
/// hook prevails (exit 43); MinGW ld.lld agrees. bald runs `d1`'s hook
/// (exit 41): 0dfbb81e7 made `Bindings::weak_winners` keep the *earliest*
/// IR weak default and localize the later ones whenever the native weak
/// selection runs. With no native weak copy bald already keeps the last
/// bitcode default, like LLD. Likely
/// `crates/bald-pe-lto-support/src/symbols.rs` (`weak_winners`) /
/// `crates/bald-pe-driver-lto/src/weak.rs`.
#[test]
fn lld_lto_later_bitcode_weak_default_prevails_over_earlier_one_next_to_a_native_weak_copy() {
    if !has("clang") || !has("llvm-dlltool") {
        eprintln!("skipping: clang or llvm-dlltool missing");
        return;
    }
    let reference = reference_lld_path(Flavor::LldLink);
    if !reference.is_file() {
        eprintln!("skipping: no reference lld-link");
        return;
    }
    let t = P::new();
    let cc = |name: &str, source: &str, flags: &[&str]| {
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
    };
    let runtime = cc(
        "rt.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         int pmain(void);\nvoid mainCRTStartup(void) { ExitProcess(pmain()); }\n",
        &[],
    );
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let main = cc("m.c", "int hook(void);\nint pmain(void) { return 40 + hook(); }\n", &[]);
    let bald = bald_as(&t, "lld-link");
    for mode in ["-flto", "-flto=thin"] {
        let label = mode.trim_start_matches('-');
        let defaults = [1, 2, 3].map(|i| {
            let flags: &[&str] = if i == 2 { &[] } else { &[mode] };
            cc(
                &format!("d{i}-{label}.c"),
                &format!(
                    "__attribute__((weak)) int hook(void) {{ return {i}; }}\n\
                     int (*volatile ref{i})(void) = hook;\n"
                ),
                flags,
            )
        });
        let mut codes = Vec::new();
        for (linker, who) in [(&reference, "ref"), (&bald, "bald")] {
            let image = t.path(&format!("{label}.{who}.exe"));
            let output = Command::new(linker)
                .current_dir(t.path(""))
                .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
                .arg(format!("/out:{}", image.display()))
                .args([&runtime, &main])
                .args(&defaults)
                .arg(&kernel32)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert!(output.status.success(), "{mode} {who}: {}", String::from_utf8_lossy(&output.stderr));
            let Some(mut command) = pe_command(&image) else {
                eprintln!("skipping: wine is unavailable");
                return;
            };
            codes.push(command.output().unwrap().status.code());
        }
        assert_eq!(codes[0], Some(43), "{mode}: LLD 23 keeps the last bitcode weak default");
        assert_eq!(codes[1], codes[0], "{mode}: bald runs LLD 23's weak default");
    }
}

/// The dylib load commands of a 64-bit Mach-O image, as `(weak, install name)`.
fn macho_dylib_loads(image: &Path) -> Vec<(bool, String)> {
    let data = std::fs::read(image).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let count = u32_at(16) as usize;
    let mut at = 32;
    let mut loads = Vec::new();
    for _ in 0..count {
        let (cmd, size) = (u32_at(at), u32_at(at + 4) as usize);
        if cmd == 0xc || cmd == 0x8000_0018 {
            let name = &data[at + u32_at(at + 8) as usize..at + size];
            let name = name.split(|&b| b == 0).next().unwrap();
            loads.push((cmd != 0xc, String::from_utf8_lossy(name).into_owned()));
        }
        at += size;
    }
    loads
}

/// Severity: wrong-output. Input: compiler-generated (round-35 run of the
/// round-30 Mach-O `--incremental` weak-import fuzzer, seeds 4232/4248 and
/// 4255/4259, reduced: an x86-64 or arm64 executable linked
/// `-dead_strip -framework Foo`; an edit to a second object adds an unused
/// helper naming a `Foo` symbol).
/// ld64.lld 23 decides a library's weakness from every object reference,
/// dead-stripped or not, and so does bald's own full link: (a) when `main`
/// reads `foo_d` declared `__attribute__((weak_import))` and the new dead
/// helper takes the address of an ordinary `foo_f`, `Foo` becomes a strong
/// `LC_LOAD_DYLIB`; (b) when nothing referenced `Foo` (strong load) and the
/// dead helper calls a `weak_import` `foo_f`, it becomes
/// `LC_LOAD_WEAK_DYLIB`. The cached patch (`patch-link`) keeps the old
/// command in both cases, so the patched executable launches without `Foo`
/// where ld64.lld's refuses to (a), or refuses where it would launch (b).
/// 6a7d05614 made the patch keep dead-only dylib declarations
/// (`bald-macho-incr-imports` `declarations::library`), but the
/// load-command rewrite takes only their presence for libraries it already
/// tracks, never the strength the new dead declarations carry. Without
/// `-dead_strip` the patch is right. (b) is the "opposite edit" (seed 4019)
/// that audit34_nonelfregress::macho_incremental_patch_drops_a_reexported_library_only_dead_code_named
/// names but does not assert. Likely
/// `crates/bald-macho-incr-imports/src/policy.rs`.
#[test]
fn macho_incremental_patch_recomputes_library_weakness_for_new_dead_only_references() {
    if !bald_test_support_macho::macho::have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = bald_test_support_macho::macho::Md::new();
    let targets = "[ arm64-macos, x86_64-macos ]";
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    let framework = root.join("System/Library/Frameworks/Foo.framework");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::create_dir_all(&framework).unwrap();
    std::fs::write(
        lib.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    let install = "/System/Library/Frameworks/Foo.framework/Versions/A/Foo";
    std::fs::write(
        framework.join("Foo.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '{install}'\n\
             exports:\n  - targets: {targets}\n    symbols: [ _foo_f, _foo_d ]\n...\n"
        ),
    )
    .unwrap();
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let bald = bald_executable();
    // (label, main.c, the helper the edit adds, Foo weak before, Foo weak after)
    let cases = [
        (
            "dead strong reference added",
            "extern int foo_d __attribute__((weak_import));\nint main(void) { return &foo_d ? foo_d : 0; }\n",
            "extern int foo_f(void);\nint helper(void) { return (int)(long)foo_f; }\n",
            true,
            false,
        ),
        (
            "dead weak reference added",
            "int main(void) { return 0; }\n",
            "extern int foo_f(void) __attribute__((weak_import));\nint helper(void) { return foo_f ? foo_f() : 0; }\n",
            false,
            true,
        ),
    ];
    for (case, (label, main_source, edited, before, after)) in cases.into_iter().enumerate() {
        for arch in ["x86_64", "arm64"] {
            let target = format!("{arch}-apple-macos11");
            let compiler = ["clang", "-target", target.as_str()];
            let main = t.compile(&compiler, &format!("main-{case}-{arch}.c"), main_source, &["-O1"]);
            let helper_name = format!("helper-{case}-{arch}.c");
            let link = |linker: &Path, out: &Path, cache: Option<&Path>, helper: &Path| {
                let mut command = Command::new(linker);
                match cache {
                    Some(cache) => command.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", cache),
                    None => command.env("BALD_CACHE", "0"),
                };
                let output = command
                    .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
                    .arg(&root)
                    .args(["-lSystem", "-framework", "Foo", "-dead_strip", "-o"])
                    .arg(out)
                    .arg(&main)
                    .arg(helper)
                    .output()
                    .unwrap();
                bald_test_support_macho::macho::assert_success(&output, "link");
                String::from_utf8_lossy(&output.stderr).into_owned()
            };
            let cache = t.path(&format!("cache-{case}-{arch}"));
            let cached = t.path(&format!("cached-{case}-{arch}"));
            let helper = t.compile(&compiler, &helper_name, "int helper(void) { return 1; }\n", &["-O1"]);
            link(&bald, &cached, Some(&cache), &helper);
            assert!(macho_dylib_loads(&cached).contains(&(before, install.to_owned())), "{label} {arch}: before");
            std::thread::sleep(std::time::Duration::from_millis(1100));
            let helper = t.compile(&compiler, &helper_name, edited, &["-O1"]);
            let stats = link(&bald, &cached, Some(&cache), &helper);
            assert!(stats.contains("patch-link"), "{label} {arch}: the edit is patched in place: {stats}");
            let fresh = t.path(&format!("fresh-{case}-{arch}"));
            link(&bald, &fresh, None, &helper);
            let want = macho_dylib_loads(&fresh);
            if reference.is_file() {
                let out = t.path(&format!("reference-{case}-{arch}"));
                link(&reference, &out, None, &helper);
                assert_eq!(macho_dylib_loads(&out), want, "{label} {arch}: bald's full link matches ld64.lld 23");
            }
            assert!(want.contains(&(after, install.to_owned())), "{label} {arch}: ld64.lld's Foo load command");
            assert_eq!(macho_dylib_loads(&cached), want, "{label} {arch}: the patched image's load commands");
            // The next edit changes the other object: the newly recorded
            // dead declaration must still influence the library's strength.
            std::thread::sleep(std::time::Duration::from_millis(1100));
            let retained = main_source.replace(
                "int main(void) {",
                "int main(void) { volatile int marker = 1; (void)marker;",
            );
            t.compile(&compiler, &format!("main-{case}-{arch}.c"), &retained, &["-O1"]);
            let stats = link(&bald, &cached, Some(&cache), &helper);
            assert!(stats.contains("patch-link") || stats.contains("patch-plain"), "{label} {arch}: {stats}");
            link(&bald, &fresh, None, &helper);
            assert_eq!(macho_dylib_loads(&fresh), want, "{label} {arch}: retained declaration");
            assert_eq!(macho_dylib_loads(&cached), want, "{label} {arch}: declaration survives another patch");
        }
    }
}

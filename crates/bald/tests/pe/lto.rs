use bald_test_support_pe::pe::*;
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn library() -> Option<PathBuf> {
    if !tools() {
        return None;
    }
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        for name in [
            "LTO.dll",
            "../lib/libLTO.dylib",
            "../lib/libLTO.so",
            "libLTO.so",
        ] {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for dir in std::env::split_paths(&paths) {
        let clang = dir.join(if cfg!(windows) { "clang.exe" } else { "clang" });
        if let Ok(real) = clang.canonicalize()
            && let Some(bin) = real.parent()
        {
            for name in ["LTO.dll", "../lib/libLTO.so", "../lib/libLTO.dylib"] {
                let p = bin.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    assert!(
        std::env::var_os("BALD_REQUIRE_PE_LTO").is_none(),
        "required compiler libLTO unavailable"
    );
    eprintln!("skipping PE LTO: no compiler libLTO on PATH");
    None
}
fn cc(t: &P, stem: &str, source: &str, target: &str, mode: &str) -> PathBuf {
    t.cc_flags(
        target,
        &format!("{stem}.c"),
        source,
        &[mode, "-O2", "-g", "-gcodeview", "-fno-stack-protector"],
    )
}
fn archive(t: &P, stem: &str, objects: &[&Path], thin: bool) -> PathBuf {
    let path = t.path(&format!("{stem}.lib"));
    let output = Command::new("llvm-ar")
        .arg(if thin { "crsT" } else { "crs" })
        .arg(&path)
        .args(objects)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    path
}
fn command(t: &P, library: &Path, machine: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
    c.args([
        "--no-fork",
        "/entry:entry",
        "/nodefaultlib",
        "/subsystem:console",
        "/debug:full",
        "/incremental",
        "--stats",
        "--lto-library",
    ])
    .arg(library)
    .arg(format!("/machine:{machine}"))
    .arg(format!("/out:{}", t.path("app.exe").display()))
    .arg(format!("/pdb:{}", t.path("app.pdb").display()));
    c
}
fn success(output: Output) -> Output {
    assert!(output.status.success(), "{output:?}");
    output
}
fn disassemble(path: &Path) -> String {
    String::from_utf8(
        success(
            Command::new("llvm-objdump")
                .arg("-d")
                .arg(path)
                .output()
                .unwrap(),
        )
        .stdout,
    )
    .unwrap()
}

#[test]
fn excluded_bitcode_archives_require_symbol_level_export_filters() {
    let Some(lto) = library() else { return };
    let t = P::new();
    let main = t.cc(
        "main.c",
        "int helper(void); int entry(void) { return helper(); }",
    );
    let helper = cc(
        &t,
        "helper",
        "int helper(void) { return 42; }",
        "x86_64-pc-windows-msvc",
        "-flto",
    );
    for thin in [false, true] {
        let lib = archive(&t, if thin { "thin" } else { "regular" }, &[&helper], thin);
        let mut link = command(&t, &lto, "x64");
        link.args(["/dll", "--export-all-symbols"])
            .arg(&main)
            .arg(&lib);
        let rejected = link.arg("--exclude-libs=ALL").output().unwrap();
        assert!(!rejected.status.success(), "{rejected:?}");
        assert!(
            String::from_utf8_lossy(&rejected.stderr)
                .contains("cannot filter selected LLVM bitcode"),
            "{rejected:?}"
        );
        success(
            command(&t, &lto, "x64")
                .args(["/dll", "--export-all-symbols", "--exclude-symbols=helper"])
                .arg(&main)
                .arg(&lib)
                .output()
                .unwrap(),
        );
    }
}

#[test]
fn full_and_thin_bitcode_link_mixed_archives_and_preserve_exports() {
    let Some(library) = library() else {
        return;
    };
    for (target, machine, immediate) in [
        ("x86_64-pc-windows-msvc", "x64", "$0x2a"),
        ("aarch64-pc-windows-msvc", "arm64", "#0x2a"),
    ] {
        for (mode, thin_archive) in [("-flto", false), ("-flto=thin", true)] {
            let t = P::new();
            let entry = cc(
                &t,
                "entry",
                "extern int helper(void); __declspec(dllexport) int entry(void){return helper();}",
                target,
                mode,
            );
            let helper = cc(
                &t,
                "helper",
                "extern int native(void); int helper(void){return native()+22;} int kept(void){return 7;}",
                target,
                mode,
            );
            let native = cc(
                &t,
                "native",
                "int native(void){return 20;}",
                target,
                "-fno-lto",
            );
            let dead = cc(
                &t,
                "dead",
                "extern int missing(void); int entry(void){return missing();}",
                target,
                mode,
            );
            let lib = archive(&t, "mixed", &[&helper, &native, &dead], thin_archive);
            let mut c = command(&t, &library, machine);
            c.args(["/export:kept_alias=kept", "/include:kept"])
                .arg(&entry)
                .arg(&lib);
            let cold = success(c.output().unwrap());
            assert!(
                String::from_utf8_lossy(&cold.stderr).contains("pe-lto"),
                "{cold:?}"
            );
            let exports = success(
                Command::new("llvm-readobj")
                    .arg("--coff-exports")
                    .arg(t.path("app.exe"))
                    .output()
                    .unwrap(),
            );
            let text = String::from_utf8_lossy(&exports.stdout);
            for symbol in ["entry", "kept_alias"] {
                assert!(text.contains(symbol), "{text}");
            }
            let pdb = success(
                Command::new("llvm-pdbutil")
                    .args(["dump", "-symbols", "-l"])
                    .arg(t.path("app.pdb"))
                    .output()
                    .unwrap(),
            );
            assert!(
                String::from_utf8_lossy(&pdb.stdout).contains("helper.c"),
                "{pdb:?}"
            );
            let warm = success(c.output().unwrap());
            assert!(
                String::from_utf8_lossy(&warm.stderr).contains("null-link"),
                "{warm:?}"
            );
            if machine == "x64"
                && let Some(mut run) = pe_command(&t.path("app.exe"))
            {
                assert_eq!(run.status().unwrap().code(), Some(42));
            }
            // A thin archive member is tracked independently of its envelope.
            cc(
                &t,
                "helper",
                "extern int native(void); int helper(void){return native()+23;} int kept(void){return 7;}",
                target,
                mode,
            );
            if !thin_archive {
                archive(&t, "mixed", &[&helper, &native, &dead], false);
            }
            let changed = success(c.output().unwrap());
            assert!(
                !String::from_utf8_lossy(&changed.stderr).contains("null-link"),
                "{changed:?}"
            );
            let changed_image = std::fs::read(t.path("app.exe")).unwrap();
            let changed_pdb = std::fs::read(t.path("app.pdb")).unwrap();
            success(c.env("BALD_CACHE", "0").output().unwrap());
            assert_eq!(changed_image, std::fs::read(t.path("app.exe")).unwrap());
            assert_eq!(changed_pdb, std::fs::read(t.path("app.pdb")).unwrap());
            // Two IR modules really optimize together: the call disappears.
            let constant = cc(&t, "constant", "int helper(void){return 42;}", target, mode);
            let mut optimized = command(&t, &library, machine);
            success(optimized.arg(&entry).arg(&constant).output().unwrap());
            let asm = disassemble(&t.path("app.exe"));
            assert!(asm.contains(immediate), "{asm}");
            assert!(
                !asm.contains("callq") && !asm.contains("\tbl\t"),
                "cross-module call survived: {asm}"
            );
        }
    }
}

#[test]
fn lto_discovers_codegen_runtime_bitcode_and_default_libraries() {
    let Some(library) = library() else {
        return;
    };
    for (entry_mode, runtime_mode) in [
        ("-flto", "-flto"),
        ("-flto=thin", "-flto=thin"),
        ("-flto=thin", "-flto"),
    ] {
        let t = P::new();
        let target = "x86_64-pc-windows-msvc";
        // Exercise ordinary compiler defaults, including the differing
        // EnableSplitLTOUnit flags in mixed full/ThinLTO inputs.
        let compile = |stem: &str, source: &str, mode: &str| {
            t.cc_flags(
                target,
                &format!("{stem}.c"),
                source,
                &[mode, "-O2", "-g", "-gcodeview"],
            )
        };
        let entry = compile(
            "entry",
            "#pragma comment(lib, \"runtime\")\n__declspec(dllexport) void entry(void*d,void*s,unsigned long long n){__builtin_memcpy(d,s,n);}",
            entry_mode,
        );
        let runtime = compile(
            "runtime",
            "void* memcpy(void*d,const void*s,unsigned long long n){volatile char *a=d;const volatile char *b=s;for(unsigned long long i=0;i<n;++i)a[i]=b[i];return d;}",
            runtime_mode,
        );
        let other = compile("other", "int anchor(void) { return 0; }", entry_mode);
        archive(&t, "runtime", &[&runtime], false);
        // Allow the pragma's default library. Its bitcode memcpy member becomes
        // needed only after the first code-generation pass lowers llvm.memcpy.
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args([
                "--no-fork",
                "/machine:x64",
                "/entry:entry",
                "--stats",
                "--lto-O1",
                "--lto-library",
            ])
            .arg(&library)
            .arg(format!("/libpath:{}", t.dir.path().display()))
            .arg(format!("/out:{}", t.path("runtime.exe").display()))
            .arg(entry)
            .arg(other)
            .output()
            .unwrap();
        let out = success(out);
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .matches("pe-lto:")
                .count()
                >= 2,
            "{out:?}"
        );
    }
}

#[test]
fn lto_rejects_wrong_targets_duplicate_inputs_and_missing_libraries() {
    let Some(library) = library() else {
        return;
    };
    let t = P::new();
    let target = "x86_64-pc-windows-msvc";
    let input = cc(&t, "entry", "int entry(void){return 42;}", target, "-flto");
    let duplicate = command(&t, &library, "x64")
        .arg(&input)
        .arg(&input)
        .output()
        .unwrap();
    assert!(!duplicate.status.success(), "{duplicate:?}");
    assert!(
        String::from_utf8_lossy(&duplicate.stderr).contains("duplicate LLVM bitcode input"),
        "{duplicate:?}"
    );
    let missing = command(&t, &t.path("missing-library"), "x64")
        .arg(&input)
        .output()
        .unwrap();
    assert!(!missing.status.success(), "{missing:?}");
    let wrong = cc(
        &t,
        "wrong",
        "int entry(void){return 42;}",
        "x86_64-unknown-linux-gnu",
        "-flto",
    );
    let output = command(&t, &library, "x64").arg(wrong).output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("not PE/COFF"),
        "{output:?}"
    );
}

#[test]
fn native_definitions_override_weak_bitcode_and_library_discovery_works() {
    let Some(_) = library() else {
        return;
    };
    for (weak_mode, strong_mode) in [
        ("-flto", "-fno-lto"),
        ("-flto=thin", "-flto"),
        ("-flto", "-flto=thin"),
    ] {
        let t = P::new();
        let target = "x86_64-pc-windows-msvc";
        let weak = cc(
            &t,
            "weak",
            "__attribute__((weak)) int choose(void){return 7;} __declspec(dllexport) int entry(void){return choose();}",
            target,
            weak_mode,
        );
        let native = cc(
            &t,
            "native",
            "int choose(void){return 42;}",
            target,
            strong_mode,
        );
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
        c.args([
            "--no-fork",
            "/machine:x64",
            "/entry:entry",
            "/nodefaultlib",
            "/opt:ref",
            "/incremental",
            "--stats",
        ])
        .arg(format!("/out:{}", t.path("app.exe").display()))
        .arg(weak)
        .arg(native);
        success(c.output().unwrap());
        let asm = disassemble(&t.path("app.exe"));
        let native = asm.lines().find(|line| line.contains("$0x2a")).unwrap();
        let address = native.trim().split(':').next().unwrap();
        let entry = asm.split("<entry>:").nth(1).unwrap();
        assert!(
            entry.contains(&format!("0x{address}")) || entry.contains("$0x2a"),
            "entry does not use the native override: {asm}"
        );
        let warm = success(c.output().unwrap());
        assert!(
            String::from_utf8_lossy(&warm.stderr).contains("null-link"),
            "{warm:?}"
        );
        if let Some(mut run) = pe_command(&t.path("app.exe")) {
            assert_eq!(run.status().unwrap().code(), Some(42));
        }
    }
}

#[test]
fn thinlto_cache_reuses_objects_across_parallel_and_edited_links() {
    use bald_test_support_base::lto::cache_snapshot;
    let Some(library) = library() else {
        return;
    };
    for mixed in [false, true] {
        let t = P::new();
        let changing_mode = if mixed { "-flto" } else { "-flto=thin" };
        let target = "x86_64-pc-windows-msvc";
        let root = cc(
            &t,
            "root",
            "int changing(void), stable(void); int entry(void) { return changing() + stable(); }",
            target,
            "-flto=thin",
        );
        let changing = cc(
            &t,
            "changing",
            "int from_thin(void); __declspec(noinline) int changing(void) { return from_thin() + 1; }",
            target,
            changing_mode,
        );
        let stable = cc(
            &t,
            "stable",
            "int from_thin(void) { return 20; } __declspec(noinline) int stable(void) { return 20; }",
            target,
            "-flto=thin",
        );
        let cache = t.path("thin-cache");
        let mut c = command(&t, &library, "x64");
        c.args([&root, &changing, &stable])
            .arg("--lto-cache-dir")
            .arg(&cache)
            .env("BALD_CACHE", "0");
        success(c.arg("--threads=1").output().unwrap());
        let cold = cache_snapshot(&cache);
        assert_eq!(
            cold.len(),
            if mixed { 2 } else { 3 },
            "ThinLTO must cache separate module objects"
        );
        let first = std::fs::read(t.path("app.exe")).unwrap();
        success(c.arg("--threads=4").output().unwrap());
        assert_eq!(
            cache_snapshot(&cache),
            cold,
            "warm link must reuse backend objects"
        );
        assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), first);
        cc(
            &t,
            "changing",
            "int from_thin(void); __declspec(noinline) int changing(void) { return from_thin() + 2; }",
            target,
            changing_mode,
        );
        success(c.output().unwrap());
        let edited = std::fs::read(t.path("app.exe")).unwrap();
        assert_ne!(edited, first);
        let warm = cache_snapshot(&cache);
        if mixed {
            assert_eq!(
                warm, cold,
                "editing full-LTO code must reuse the ThinLTO objects"
            );
        } else {
            assert!(warm.len() > cold.len() && warm.len() < cold.len() * 2);
        }
        assert!(
            cold.iter().any(|(key, old)| warm.get(key) == Some(old)),
            "unaffected backend objects should survive an edit"
        );
        let pdb = std::fs::read(t.path("app.pdb")).unwrap();
        std::fs::remove_dir_all(&cache).unwrap();
        success(c.output().unwrap());
        assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), edited);
        assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
        if let Some(mut run) = pe_command(&t.path("app.exe")) {
            assert_eq!(run.output().unwrap().status.code(), Some(42));
        }
        let invalid = t.path("cache-is-a-file");
        std::fs::write(&invalid, b"keep me").unwrap();
        let failed = c
            .arg(format!("--lto-cache-dir={}", invalid.display()))
            .output()
            .unwrap();
        assert!(!failed.status.success(), "{failed:?}");
        assert!(
            String::from_utf8_lossy(&failed.stderr).contains("ThinLTO cache"),
            "{failed:?}"
        );
        assert_eq!(std::fs::read(invalid).unwrap(), b"keep me");
    }
}

#[test]
fn mixed_lto_comdat_order_and_duplicate_strong_definitions_are_preserved() {
    let Some(library) = library() else {
        return;
    };
    let t = P::new();
    let target = "x86_64-pc-windows-msvc";
    let entry = cc(
        &t,
        "entry",
        "extern int choose; int entry(void){return choose;}",
        target,
        "-fno-lto",
    );
    for weak in [true, false] {
        let attribute = if weak { "__declspec(selectany)" } else { "" };
        let a = cc(
            &t,
            "a",
            &format!("{attribute} int choose = 7;"),
            target,
            "-flto=thin",
        );
        let b = cc(
            &t,
            "b",
            &format!("{attribute} int choose = 11;"),
            target,
            "-flto",
        );
        for (first, second, expected) in [(&a, &b, 7), (&b, &a, 11)] {
            let output = command(&t, &library, "x64")
                .args([&entry, first, second])
                .output()
                .unwrap();
            if !weak {
                assert!(!output.status.success(), "{output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("duplicate symbol `choose`")
                        || String::from_utf8_lossy(&output.stderr)
                            .contains("duplicate LLVM symbol: choose"),
                    "{output:?}"
                );
                continue;
            }
            success(output);
            let data = pe_section_bytes(&t.path("app.exe"), b".data");
            assert_eq!(i32::from_le_bytes(data[..4].try_into().unwrap()), expected);
            if let Some(mut run) = pe_command(&t.path("app.exe")) {
                assert_eq!(run.output().unwrap().status.code(), Some(expected));
            }
        }
    }
}

#[test]
fn lto_backend_options_change_codegen_and_separate_thin_cache_entries() {
    let Some(library) = library() else {
        return;
    };
    for mode in ["-flto", "-flto=thin"] {
        let t = P::new();
        let object = t.cc_flags("x86_64-pc-windows-msvc", "code.c",
            "int value(int x){return x+1;} __declspec(dllexport) int entry(void){return value(41);}",
            &[mode, "-O0", "-Xclang", "-disable-O0-optnone"]);
        let cache = t.path("cache");
        let link = |option: &str| {
            let mut c = command(&t, &library, "x64");
            c.arg(&object)
                .arg(option)
                .arg("--lto-cache-dir")
                .arg(&cache)
                .env("BALD_CACHE", "0");
            success(c.output().unwrap());
            pe_section_bytes(&t.path("app.exe"), b".text")
        };
        let unoptimized = link("--lto-O0");
        let optimized = link("--lto-O3");
        assert_ne!(unoptimized, optimized, "{mode} ignored optimization level");
        assert_eq!(link("/mllvm:-O0"), unoptimized);
        assert_eq!(link("--lto-O3"), optimized);
        if mode == "-flto=thin" {
            let directories: Vec<_> = std::fs::read_dir(&cache)
                .unwrap()
                .map(Result::unwrap)
                .filter(|entry| entry.file_type().unwrap().is_dir())
                .collect();
            assert_eq!(
                directories.len(),
                2,
                "backend settings require independent cache namespaces"
            );
            for directory in directories {
                assert!(!bald_test_support_base::lto::cache_snapshot(&directory.path()).is_empty());
            }
        }
        std::fs::write(t.path("app.exe"), b"previous image").unwrap();
        let failed = command(&t, &library, "x64")
            .arg(&object)
            .args(["-mllvm", "-bald-nonexistent-backend-option"])
            .output()
            .unwrap();
        assert!(!failed.status.success(), "{failed:?}");
        assert!(
            String::from_utf8_lossy(&failed.stderr).contains("bald-nonexistent-backend-option"),
            "{failed:?}"
        );
        assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), b"previous image");
    }
}

#![cfg(target_os = "linux")]
//! Round-7 audit of the side outputs and probes that build systems consume:
//! `--reproduce` archives replayed with the reference linker, the
//! `LLD_REPRODUCE` environment variable, and the version probes Meson runs.
//! Expected behaviour is the pinned LLD 23's, checked by hand.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld};

fn have(tool: &str, probe: &str) -> bool {
    Command::new(tool).arg(probe).output().is_ok_and(|o| o.status.success())
}

/// bald run under `name` (a symlink in `dir`).
fn personality(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn run(cmd: &mut Command) -> Output {
    cmd.env("BALD_CACHE", "0").output().expect("spawn")
}

fn show(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// Severity: rejection. Input: real-project:meson (linker detection for
/// clang-cl / lld-link builds).
/// Meson's `guess_win_linker` identifies an MSVC-style linker by running
/// `<linker> /logo --version` and looking for `LLD` on the first line of
/// stdout. lld-link 23 handles `--version` before any other argument: it
/// prints `LLD 23.1.1 (...)` and exits 0, ignoring `/logo` (which it would
/// otherwise read as an input path). bald run as lld-link refuses the probe
/// with "unknown option /logo" and prints no version, so Meson cannot
/// determine the linker ("Unable to determine dynamic linker") and the
/// project fails to configure with bald as `c_ld = lld-link`.
#[test]
fn lld_link_version_probe_with_logo_prints_the_version() {
    let dir = tempfile::tempdir().unwrap();
    let lld_link = personality(dir.path(), "lld-link");
    let out = run(Command::new(&lld_link).args(["/logo", "--version"]).current_dir(dir.path()));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first = stdout.lines().next().unwrap_or("");
    assert!(
        out.status.success() && first.contains("LLD"),
        "`lld-link /logo --version` must print the LLD version line and exit 0, as lld-link 23 does; got {:?}:\n{}",
        out.status.code(),
        show(&out)
    );
}

/// Severity: wrong-output. Input: compiler-generated (`cc -c` of a one-line
/// `main`), linked the way a build captures a crash reproducer without
/// editing its link flags.
/// LLD's drivers (`ld.lld`, `ld64.lld`, `lld-link`, `wasm-ld`) take the
/// reproducer path from the `LLD_REPRODUCE` environment variable when no
/// `--reproduce`/`/reproduce:` option is given, and write the tarball
/// (response.txt plus every input) there; LLD 23 does so for all four.
/// bald reads no such variable under any personality: the link succeeds and
/// no tarball appears, so the reproducer the build asked for is missing.
#[test]
fn lld_reproduce_environment_variable_writes_the_tarball() {
    if !have("cc", "--version") {
        eprintln!("skipping: cc is missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("m.c");
    std::fs::write(&src, "int main(void) { return 0; }\n").unwrap();
    let obj = dir.path().join("m.o");
    let cc = Command::new("cc").arg("-c").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(cc.status.success(), "cc: {}", show(&cc));
    let ld_lld = personality(dir.path(), "ld.lld");
    let tar = dir.path().join("env-repro.tar");
    let out = run(Command::new(&ld_lld)
        .env("LLD_REPRODUCE", &tar)
        .args(["m.o", "-e", "main", "-o", "m.out"])
        .current_dir(dir.path()));
    assert!(out.status.success(), "link: {}", show(&out));
    assert!(
        tar.is_file(),
        "LLD_REPRODUCE={} names the reproducer tarball (LLD 23 writes it); bald wrote none",
        tar.display()
    );
}

/// An empty ambient value still requests a reproducer. A nonempty CLI path
/// overrides it; only COFF's `/linkrepro:` explicitly disables reproduction.
#[test]
fn lld_empty_reproducer_paths_follow_each_personality() {
    if !have("cc", "--version") || !have("clang", "--version") {
        eprintln!("skipping: cc or clang is missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("m.c"), "int main(void) { return 0; }\n").unwrap();
    std::fs::write(root.join("w.c"), "int add(int x) { return x + 1; }\n").unwrap();
    for (compiler, options) in [
        ("cc", vec!["-c", "m.c", "-o", "m.o"]),
        ("clang", vec!["-target", "arm64-apple-macos13", "-c", "m.c", "-o", "mm.o"]),
        ("clang", vec!["-target", "x86_64-pc-windows-msvc", "-c", "m.c", "-o", "m.obj"]),
        ("clang", vec!["-target", "wasm32", "-c", "w.c", "-o", "w.o"]),
    ] {
        let output = Command::new(compiler).args(options).current_dir(root).output().unwrap();
        assert!(output.status.success(), "{compiler}: {}", show(&output));
    }
    std::fs::create_dir_all(root.join("sdk/usr/lib")).unwrap();
    std::fs::write(root.join("sdk/usr/lib/libSystem.tbd"), SYSTEM_TBD).unwrap();
    let cases = [
        ("ld.lld", Flavor::LdLld, vec!["m.o", "-e", "main", "-o", "elf.out"]),
        (
            "ld64.lld",
            Flavor::Ld64Lld,
            vec![
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "13",
                "13",
                "-syslibroot",
                "sdk",
                "-lSystem",
                "mm.o",
                "-o",
                "macho.out",
            ],
        ),
        (
            "lld-link",
            Flavor::LldLink,
            vec!["/entry:main", "/subsystem:console", "/nodefaultlib", "m.obj", "/out:pe.exe"],
        ),
        ("wasm-ld", Flavor::WasmLd, vec!["--no-entry", "--export=add", "w.o", "-o", "module.wasm"]),
    ];
    for (name, flavor, options) in cases {
        let driver = personality(root, name);
        for reference in [false, true] {
            let mut command = if reference { reference_lld(flavor) } else { Command::new(&driver) };
            command.args(&options).current_dir(root).env("LLD_REPRODUCE", "");
            let output = run(&mut command);
            assert!(
                !output.status.success(),
                "{name} reference={reference} accepted empty ambient path: {}",
                show(&output)
            );

            let tar = root.join(format!("{name}-{reference}.tar"));
            let override_arg = if name == "lld-link" {
                format!("/reproduce:{}", tar.display())
            } else {
                format!("--reproduce={}", tar.display())
            };
            let output = run(command.arg(&override_arg));
            assert!(output.status.success() && tar.is_file(), "{name} CLI override: {}", show(&output));

            // Last explicit path wins, including an empty path. COFF has a
            // separate directory option whose empty value disables capture.
            let empty_arg = if name == "lld-link" { "/reproduce:" } else { "--reproduce=" };
            let output = run(command.arg(empty_arg));
            assert!(!output.status.success(), "{name} accepted empty CLI path: {}", show(&output));
            if name == "lld-link" {
                let disabled = root.join(format!("disabled-{reference}.tar"));
                let mut command = if reference { reference_lld(flavor) } else { Command::new(&driver) };
                let output =
                    run(command.args(&options).arg("/linkrepro:").current_dir(root).env("LLD_REPRODUCE", &disabled));
                assert!(output.status.success() && !disabled.exists(), "COFF disabling: {}", show(&output));
            }
        }
    }
    let gnu = personality(root, "ld");
    for ambient in ["", "gnu-ignored.tar"] {
        let output = run(Command::new(&gnu)
            .args(["m.o", "-e", "main", "-o", "gnu.out"])
            .current_dir(root)
            .env("LLD_REPRODUCE", ambient));
        assert!(output.status.success(), "GNU env isolation: {}", show(&output));
    }
    assert!(!root.join("gnu-ignored.tar").exists());
}

/// Severity: rejection. Input: real-project:meson (linker detection for a
/// clang build targeting macOS with `-fuse-ld=lld`).
/// Meson's `guess_nix_linker` sees `LLD` in `cc -Wl,--version` and then runs
/// `cc -Wl,-v`; it picks its ld64-style `LLVMLD64DynamicLinker` only when the
/// probe's stderr contains `ld64.lld`, and otherwise the ELF-style
/// `LLVMDynamicLinker`. ld64.lld 23 links the probe (no `_main`, so it fails)
/// and reports on stderr as `ld64.lld: error: ...`, after the version and
/// search paths. bald run as ld64.lld prints its version on stdout and its
/// error as `bald: error...`, so stderr never names ld64.lld: Meson treats it
/// as an ELF linker and passes `-Wl,--as-needed`, `-Wl,-soname,...`,
/// `-Wl,--no-undefined`, which bald's ld64.lld refuses ("unknown argument:
/// --as-needed"), so every Meson target fails to link.
#[test]
fn ld64_lld_verbose_probe_names_ld64_lld_on_stderr() {
    if !have("clang", "--version") {
        eprintln!("skipping: clang is missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sdk = dir.path().join("sdk");
    std::fs::create_dir_all(sdk.join("usr/lib")).unwrap();
    std::fs::write(sdk.join("usr/lib/libSystem.tbd"), SYSTEM_TBD).unwrap();
    let ld64 = personality(dir.path(), "ld64.lld");
    let out = run(Command::new("clang")
        .args(["--target=arm64-apple-macos13", "-fuse-ld=lld"])
        .arg(format!("--ld-path={}", ld64.display()))
        .arg("-isysroot")
        .arg(&sdk)
        .args(["-Wl,-v", "-o", "probe"])
        .current_dir(dir.path()));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ld64.lld"),
        "Meson's `cc -Wl,-v` probe finds ld64.lld 23 by `ld64.lld` on stderr; bald's stderr never names it:\n{}",
        show(&out)
    );
}

/// Severity: wrong-output. Input: compiler-generated (`cc -c` of a one-line
/// `main`; `clang --target=arm64-apple-macos13 -c` of the same).
/// With a bare `--time-trace`, LLD 23 (LLVM 23's `timeTraceProfilerWrite`)
/// writes the Chrome trace to `<output>.time-trace.json`, for ld.lld and
/// ld64.lld alike. bald's wasm-ld personality already uses that name, but
/// run as ld.lld or ld64.lld it writes `<output>.time-trace`, so scripts and
/// CI steps that collect `*.time-trace.json` after a build find no linker
/// trace.
#[test]
fn lld_time_trace_default_file_has_the_json_suffix() {
    if !have("cc", "--version") || !have("clang", "--version") {
        eprintln!("skipping: cc or clang is missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let src = root.join("m.c");
    std::fs::write(&src, "int main(void) { return 0; }\n").unwrap();
    let cc = Command::new("cc").arg("-c").arg(&src).arg("-o").arg(root.join("m.o")).output().unwrap();
    assert!(cc.status.success(), "cc: {}", show(&cc));
    let clang = Command::new("clang")
        .args(["--target=arm64-apple-macos13", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(root.join("mm.o"))
        .output()
        .unwrap();
    assert!(clang.status.success(), "clang: {}", show(&clang));
    std::fs::create_dir_all(root.join("sdk/usr/lib")).unwrap();
    std::fs::write(root.join("sdk/usr/lib/libSystem.tbd"), SYSTEM_TBD).unwrap();

    let ld_lld = personality(root, "ld.lld");
    let out = run(Command::new(&ld_lld).args(["m.o", "-e", "main", "-o", "elf.out", "--time-trace"]).current_dir(root));
    assert!(out.status.success(), "ld.lld link: {}", show(&out));
    let ld64 = personality(root, "ld64.lld");
    let out = run(Command::new(&ld64)
        .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-syslibroot", "sdk", "-lSystem"])
        .args(["mm.o", "-o", "macho.out", "--time-trace"])
        .current_dir(root));
    assert!(out.status.success(), "ld64.lld link: {}", show(&out));

    let missing: Vec<&str> = ["elf.out.time-trace.json", "macho.out.time-trace.json"]
        .into_iter()
        .filter(|n| !root.join(n).is_file())
        .collect();
    let mut present: Vec<String> =
        std::fs::read_dir(root).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    present.sort();
    assert!(missing.is_empty(), "LLD 23 writes {missing:?}; bald wrote {present:?}");
}

const FOO_TBD: &str = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
    install-name: '/Library/Frameworks/Foo.framework/Versions/A/Foo'\n\
    exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _foo ]\n...\n";

const SYSTEM_TBD: &str = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
    install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
    exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _puts, dyld_stub_binder ]\n...\n";

/// Severity: wrong-output. Input: compiler-generated (`clang --target=arm64-apple-macos13`),
/// linked with the options clang's Darwin driver passes (`-syslibroot <SDK>`,
/// `-F<dir> -framework Foo`, `-lSystem`).
/// ld64.lld 23's `--reproduce` archives the libraries and frameworks it finds
/// and rewrites `-syslibroot` and `-F` in response.txt to the archived copies
/// (`-syslibroot tmp/.../sdk`, `-F tmp/.../fw`), so `ld64.lld @response.txt`
/// in the unpacked directory relinks without the original SDK. bald archives
/// the same files but leaves both options pointing at the original absolute
/// directories (a relative `-syslibroot` is kept verbatim, which does not
/// resolve even on the original machine). Once the SDK is gone (another
/// machine, a cleaned build tree) the replay fails with "library not found
/// for -lSystem" and "framework not found for -framework Foo".
#[test]
fn macho_reproduce_rewrites_syslibroot_and_framework_paths() {
    if !have("clang", "--version") || !have("tar", "--version") {
        eprintln!("skipping: clang or tar is missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sdk = root.join("sdk");
    std::fs::create_dir_all(sdk.join("usr/lib")).unwrap();
    std::fs::write(sdk.join("usr/lib/libSystem.tbd"), SYSTEM_TBD).unwrap();
    let fw = root.join("fw");
    std::fs::create_dir_all(fw.join("Foo.framework")).unwrap();
    std::fs::write(fw.join("Foo.framework/Foo.tbd"), FOO_TBD).unwrap();
    let src = root.join("main.c");
    std::fs::write(&src, "int foo(void);\nint puts(const char *);\nint main(void) { puts(\"x\"); return foo(); }\n")
        .unwrap();
    let cc = Command::new("clang")
        .args(["--target=arm64-apple-macos13", "-O1", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(root.join("main.o"))
        .output()
        .unwrap();
    assert!(cc.status.success(), "clang: {}", show(&cc));

    let ld64 = personality(root, "ld64.lld");
    let out = run(Command::new(&ld64)
        .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-syslibroot"])
        .arg(&sdk)
        .arg(format!("-F{}", fw.display()))
        .args(["-framework", "Foo", "-lSystem", "main.o", "-o", "main", "--reproduce=repro.tar"])
        .current_dir(root));
    assert!(out.status.success(), "link: {}", show(&out));

    // The reproducer must not depend on the original SDK and framework trees.
    std::fs::rename(&sdk, root.join("sdk.gone")).unwrap();
    std::fs::rename(&fw, root.join("fw.gone")).unwrap();
    let unpack = root.join("unpack");
    std::fs::create_dir_all(&unpack).unwrap();
    let tar = Command::new("tar").arg("-C").arg(&unpack).arg("-xf").arg(root.join("repro.tar")).output().unwrap();
    assert!(tar.status.success(), "tar: {}", show(&tar));
    let replay_dir = unpack.join("repro");
    let response = std::fs::read_to_string(replay_dir.join("response.txt")).unwrap();
    let replay = reference_lld(Flavor::Ld64Lld).arg("@response.txt").current_dir(&replay_dir).output().unwrap();
    assert!(
        replay.status.success(),
        "ld64.lld 23 must relink from the reproducer alone; response.txt:\n{response}\nreplay:\n{}",
        show(&replay)
    );
}

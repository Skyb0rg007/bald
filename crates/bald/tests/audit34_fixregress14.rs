//! Round-34 audit (round 17, strict criteria): regressions and incomplete
//! repairs after FIXREGRESS13's base `3dee9e1b84` (FIXREGRESS14). Every test
//! below links a program and runs it.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, run, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Runs a PE image under wine and returns its exit code. wine 9 aborts
/// (`free(): invalid pointer`, no exit code) whenever `TMPDIR` is set, so it
/// is cleared here; a `None` is a harness failure, never a pass.
fn wine_exit(image: &Path) -> i32 {
    let out = Command::new("wine").arg(image).env("WINEDEBUG", "-all").env_remove("TMPDIR").output().unwrap();
    out.status.code().unwrap_or_else(|| {
        panic!("wine did not run {}: {:?}\n{}", image.display(), out.status, String::from_utf8_lossy(&out.stderr))
    })
}

/// A directory with `lld-link` and `ld.lld` symlinks to bald.
fn bald_bin(t: &P) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["lld-link", "ld.lld"] {
        let link = dir.join(name);
        if !link.exists() {
            std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
        }
    }
    dir
}

fn clangxx(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension(format!("{}.o", target.split('-').next_back().unwrap()));
    run(Command::new("clang++")
        .arg(format!("--target={target}"))
        .args(["-O1", "-std=c++17", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// Severity: wrong-output (category A: the program returns a different
/// value from the same program linked by LLD 23).
///
/// Reference rule: when two bitcode modules both define the same weak
/// default (`extern "C" __attribute__((weak)) int hook()`), lld-link and
/// MinGW ld.lld (LLD 23.1.1, and 18.1.3 alike) keep the LATER module's
/// definition, for `-flto` and `-flto=thin`, with or without a native object
/// that shares the modules' inline `shared()`: with `d1` (returns 1) before
/// `d2` (returns 2) the program exits 42, with `d2` before `d1` it exits 41.
///
/// Repro: the inputs of
/// `audit34_nonelfregress::lld_lto_two_weak_defaults_next_to_a_native_inline_copy_link`
/// (NONELFREGRESS-02, a refused link): `rt.obj m.obj n.obj d1 d2
/// kernel32.lib` with bald as lld-link (`x86_64-pc-windows-msvc`) or as
/// MinGW ld.lld (`x86_64-w64-windows-gnu`, `-m i386pep`). Since the repair
/// `0dfbb81e7d` ("Localize later equal weak IR defaults before COFF COMDAT
/// selection") bald links, but keeps the EARLIER module's hook: it exits 41
/// where LLD exits 42, and 42 where LLD exits 41. Without the native `n.obj`
/// bald agrees with LLD. The NONELFREGRESS test asserts the same exit codes
/// but compares `pe_command` statuses, and wine aborts under a set `TMPDIR`
/// (the repair notes validate with `TMPDIR=/dev/shm`), so both sides are
/// `None` and that test passes without running either program.
///
/// Offending function: `crates/bald-pe-lto-support/src/symbols.rs`
/// `bindings` records the earliest module as `weak_winners`, and
/// `crates/bald-pe-driver-lto/src/weak.rs` (`Selection`) localizes every
/// other module's copy, so the first module's definition survives code
/// generation; LLD's prevails from the last.
#[test]
fn a34_fixregress14_01_lto_equal_weak_defaults_keep_lld_s_winner_beside_a_native_inline_copy() {
    if !tools() || !has("clang++") || !has("llvm-dlltool") || !has("wine") {
        eprintln!("skipping: clang++, llvm-dlltool or wine missing");
        return;
    }
    let t = P::new();
    let bin = bald_bin(&t);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let header = "inline int shared() { return 2; }\n";
    let mut wrong = Vec::new();
    let mut ran = 0;
    for target in ["x86_64-pc-windows-msvc", "x86_64-w64-windows-gnu"] {
        let cc = |name: &str, source: &str, flags: &[&str]| clangxx(&t, target, name, source, flags);
        let runtime = cc(
            "rt.cpp",
            "extern \"C\" __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
             extern \"C\" int pmain();\nextern \"C\" void mainCRTStartup() { ExitProcess(pmain()); }\n",
            &[],
        );
        let main = cc("m.cpp", "extern \"C\" int hook();\nextern \"C\" int pmain() { return 40 + hook(); }\n", &[]);
        let native = cc("n.cpp", &format!("{header}int (*volatile native_ref)() = shared;\n"), &[]);
        for mode in ["-flto", "-flto=thin"] {
            let label = mode.trim_start_matches('-').replace('=', "-");
            let [d1, d2] = [1, 2].map(|i| {
                cc(
                    &format!("d{i}-{label}.cpp"),
                    &format!(
                        "{header}int (*volatile ref{i})() = shared;\n\
                         extern \"C\" __attribute__((weak)) int hook() {{ return {i}; }}\n"
                    ),
                    &[mode],
                )
            });
            for (order, defaults, expected) in [("d1-d2", [&d1, &d2], 42), ("d2-d1", [&d2, &d1], 41)] {
                for with_native in [true, false] {
                    let mut inputs = vec![&runtime, &main];
                    if with_native {
                        inputs.push(&native);
                    }
                    inputs.extend([defaults[0], defaults[1], &kernel32]);
                    let mut codes = Vec::new();
                    let msvc = target.ends_with("msvc");
                    let reference = reference_lld_path(if msvc { Flavor::LldLink } else { Flavor::LdLld });
                    let ours = bin.join(if msvc { "lld-link" } else { "ld.lld" });
                    for (who, program) in [("lld", reference), ("bald", ours)] {
                        let image = t.path(&format!("{target}-{label}-{order}-{with_native}-{who}.exe"));
                        let mut command = Command::new(program);
                        command.current_dir(t.path("")).env("BALD_CACHE", "0");
                        if msvc {
                            command
                                .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
                                .arg(format!("/out:{}", image.display()));
                        } else {
                            command
                                .args(["-m", "i386pep", "--entry=mainCRTStartup", "--subsystem=console", "-o"])
                                .arg(&image);
                        }
                        let out = command.args(&inputs).output().unwrap();
                        assert!(
                            out.status.success(),
                            "{target} {mode} {order} {who}: {}",
                            String::from_utf8_lossy(&out.stderr)
                        );
                        codes.push(wine_exit(&image));
                        ran += 1;
                    }
                    assert_eq!(
                        codes[0], expected,
                        "reference PE must execute: {target} {mode} {order} native={with_native}"
                    );
                    if codes[0] != codes[1] {
                        wrong.push(format!(
                            "{target} {mode} {order} native={with_native}: LLD 23 exits {}, bald exits {}",
                            codes[0], codes[1]
                        ));
                    }
                }
            }
        }
    }
    assert_eq!(ran, 32);
    assert!(wrong.is_empty(), "a different weak default prevails:\n{}", wrong.join("\n"));
}

#![cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

/// The undefined (imported) symbols of a Mach-O image, as `llvm-nm -m` lists them.
fn undefined_symbols(image: &Path) -> Vec<String> {
    let nm = Command::new("llvm-nm").arg("-m").arg(image).output().unwrap();
    let mut names: Vec<String> = String::from_utf8_lossy(&nm.stdout)
        .lines()
        .filter(|line| line.contains("(undefined)"))
        .filter_map(|line| line.split_whitespace().find(|word| word.starts_with('_')).map(str::to_owned))
        .collect();
    names.sort();
    names
}

/// On an OS whose libq lacks `_q0` (code kept behind an availability check or
/// never called) the patched executable fails to launch with "Symbol not found:
/// _q0", while the fresh link and ld64.lld run. arm64 chained fixups shown; the
/// import list is the same issue for x86-64 and opcode fixups.
#[test]
fn incremental_patch_drops_an_import_only_dead_code_references() {
    if !bald_test_support_macho::macho::have_tools() {
        eprintln!("skipping: Mach-O tools not available");
        return;
    }
    let t = bald_test_support_macho::macho::Md::new();
    let library = t.path("libq.tbd");
    std::fs::write(
        &library,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libq.dylib'\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _q0, _q1 ]\n...\n",
    )
    .unwrap();
    let helper = t.cc_with("helper.c", "extern int q0(void);\nint unused(void) { return q0(); }\n", &["-O1"]);
    let args = ["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-dead_strip"];
    let link = |out: &Path, cache: Option<&Path>, main: &Path| {
        let mut command = Command::new(bald_executable());
        if let Some(cache) = cache {
            command.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", cache);
        } else {
            command.env("BALD_CACHE", "0");
        }
        let output = command.args(args).arg(main).arg(&helper).arg(&library).arg("-o").arg(out).output().unwrap();
        bald_test_support_macho::macho::assert_success(&output, "bald");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let cache = t.path("cache");
    std::fs::create_dir_all(t.path("cached")).unwrap();
    let cached = t.path("cached/out");
    let main = t.cc_with(
        "main.c",
        "extern int q0(void);\nextern int q1(void);\nint main(void) { return q0() + q1(); }\n",
        &["-O1"],
    );
    link(&cached, Some(&cache), &main);
    assert_eq!(undefined_symbols(&cached), ["_q0", "_q1"], "initial link");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let main = t.cc_with("main.c", "extern int q1(void);\nint main(void) { return q1(); }\n", &["-O1"]);
    let stats = link(&cached, Some(&cache), &main);
    let fresh = t.path("fresh");
    link(&fresh, None, &main);
    assert_eq!(undefined_symbols(&fresh), ["_q1"], "full link after the edit");
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if reference.exists() {
        let out = t.path("reference");
        let output = Command::new(reference)
            .args(args)
            .arg(&main)
            .arg(&helper)
            .arg(&library)
            .arg("-o")
            .arg(&out)
            .output()
            .unwrap();
        bald_test_support_macho::macho::assert_success(&output, "ld64.lld");
        let names = undefined_symbols(&out);
        assert!(!names.iter().any(|name| name == "_q0"), "ld64.lld imports {names:?}");
    }
    assert_eq!(undefined_symbols(&cached), ["_q1"], "the patched image keeps a dead-only import:\n{stats}");
}

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// Compiles C `source` for wasm32 with `flags` into `dir/name.o`.
fn wasm_compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    std::fs::write(&c, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .args(["--target=wasm32-unknown-unknown", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

fn wasm_link(reference: bool, args: &[&OsStr], out: &Path) -> Vec<u8> {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    let output = command.args(args).arg("-o").arg(out).output().unwrap();
    assert!(
        output.status.success(),
        "{} failed: {}",
        if reference { "wasm-ld" } else { "bald" },
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(out).unwrap()
}

fn leb(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

fn wasm_name(bytes: &[u8], at: &mut usize) -> String {
    let len = leb(bytes, at) as usize;
    let name = String::from_utf8_lossy(&bytes[*at..*at + len]).into_owned();
    *at += len;
    name
}

/// The export names of a module, in export-section order.
fn export_names(module: &[u8]) -> Vec<String> {
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        if id == 7 {
            let mut at = at;
            let count = leb(module, &mut at);
            let mut names = Vec::new();
            for _ in 0..count {
                names.push(wasm_name(module, &mut at));
                at += 1;
                leb(module, &mut at);
            }
            return names;
        }
        at += size;
    }
    Vec::new()
}

/// wasm-ld exports in symbol-table insertion order, and `--wrap` only remaps
/// names: the `fn` symbol is inserted when `lib.o` defines it, after `helper`,
/// so the export order is `__wrap_fn helper fn go`. The earlier undefined
/// `__real_fn` in `wrap.o` is a different symbol that `--wrap` merely points at
/// `fn`.
#[test]
fn wrapped_definition_after_its_real_reference_keeps_its_first_seen_export_order() {
    if !tool_available("clang") || !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: clang or the reference wasm-ld not available");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let wrap = wasm_compile(
        dir,
        "wrap",
        "#define API __attribute__((visibility(\"default\")))\n\
         int __real_fn(int);\n\
         API int __wrap_fn(int x) { return __real_fn(x) + 1; }\n\
         API int helper(int x) { return x * 3; }\n",
        &["-O1", "-fPIC"],
    );
    let lib = wasm_compile(
        dir,
        "lib",
        "#define API __attribute__((visibility(\"default\")))\n\
         API int fn(int x) { return x + 2; }\n\
         API int go(int a) { return fn(a); }\n",
        &["-O1", "-fPIC"],
    );
    let args: Vec<&OsStr> = ["--experimental-pic", "-shared", "--wrap=fn"]
        .iter()
        .map(OsStr::new)
        .chain([wrap.as_os_str(), lib.as_os_str()])
        .collect();
    let reference = export_names(&wasm_link(true, &args, &dir.join("ref.wasm")));
    assert_eq!(reference, ["__wasm_call_ctors", "__wrap_fn", "helper", "fn", "go"], "reference export order");
    let bald = export_names(&wasm_link(false, &args, &dir.join("bald.wasm")));
    assert_eq!(bald, reference, "the wrapped definition is exported in its own first-seen slot");
    for flags in [
        vec!["--experimental-pic", "-shared", "--wrap=fn"],
        vec!["--no-entry", "--export-all", "--wrap=fn"],
        vec!["--no-entry", "--export-dynamic", "--wrap=fn"],
    ] {
        for reverse in [false, true] {
            let inputs = if reverse { [&lib, &wrap] } else { [&wrap, &lib] };
            let args: Vec<_> = flags.iter().map(OsStr::new).chain(inputs.iter().map(|p| p.as_os_str())).collect();
            let reference = export_names(&wasm_link(true, &args, &dir.join("reference-control.wasm")));
            let mut previous = None;
            for threads in ["--threads=1", "--threads=4"] {
                let mut args = args.clone();
                args.push(OsStr::new(threads));
                let bytes = wasm_link(false, &args, &dir.join("control.wasm"));
                assert_eq!(export_names(&bytes), reference, "{flags:?}, reverse={reverse}");
                if let Some(previous) = &previous {
                    assert_eq!(&bytes, previous);
                }
                previous = Some(bytes);
            }
        }
    }
}

#[test]
fn incremental_import_membership_and_strength_survive_repeated_edits() {
    if !bald_test_support_macho::macho::have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            let t = bald_test_support_macho::macho::Md::new();
            let target = format!("{arch}-apple-macos13");
            let compile = |name: &str, source: &str| t.cc_with(name, source, &["-O1", "-target", &target]);
            let library = t.path("libq.tbd");
            std::fs::write(&library, "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '/usr/lib/libq.dylib'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ _q0, _q1 ]\n...\n").unwrap();
            let helper = compile("helper.c", "extern int q0(void); int kept(void){return q0();}\n");
            let dead = compile("dead.c", "extern int q0(void); int unused(void){return q0();}\n");
            let cache = t.path("cache");
            let cached = t.path("cached");
            let link = |out: &Path, main: &Path, incremental: bool| {
                let mut cmd = Command::new(bald_executable());
                cmd.args([
                    "-arch",
                    arch,
                    "-platform_version",
                    "macos",
                    "13.0",
                    "13.0",
                    "-dead_strip",
                    if chained { "-fixup_chains" } else { "-no_fixup_chains" },
                ]);
                if incremental {
                    cmd.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", &cache);
                } else {
                    cmd.env("BALD_CACHE", "0");
                }
                let out = cmd.arg(main).arg(&helper).arg(&dead).arg(&library).arg("-o").arg(out).output().unwrap();
                bald_test_support_macho::macho::assert_success(&out, "repeated import patch");
                String::from_utf8_lossy(&out.stderr).into_owned()
            };
            let main = compile(
                "main.c",
                "extern int q0(void),q1(void),kept(void); int main(void){return q0()+kept()+q1();}\n",
            );
            link(&cached, &main, true);
            for extra in ["", "+1"] {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let main = compile(
                    "main.c",
                    &format!("extern int q1(void),kept(void); int main(void){{return kept()+q1(){extra};}}\n"),
                );
                let stats = link(&cached, &main, true);
                assert!(stats.contains("patch-link:"), "{arch}, chained={chained}: {stats}");
                let fresh = t.path("fresh");
                link(&fresh, &main, false);
                assert_eq!(undefined_symbols(&cached), undefined_symbols(&fresh));
                assert_eq!(undefined_symbols(&cached), ["_q0", "_q1"]);
            }
        }
    }
}

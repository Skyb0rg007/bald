#![cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use crate::support::{compile, wasm_link, wasm_setup};
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_wasm_objects::{I32_RESULT, Object, Scratch, cat, execute, insert_section, name, vec};
use bald_test_support_wasm_reader::{export_names, function_names};

/// wasm-ld names every function in the `name` section after the first symbol
/// its object defines for it. `--wrap=al` only swaps which symbol the names
/// `al`, `__real_al` and `__wrap_al` reach; the body defined as `body`, with
/// `al` an alias of it, is still named `body`.
#[test]
fn wrapped_alias_keeps_its_body_name_in_the_name_section() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let object = compile(
        dir,
        "alias",
        "int body(int x) { return x * 5 + 1; }\n\
         int al(int) __attribute__((alias(\"body\")));\n\
         int __real_al(int);\n\
         int __wrap_al(int x) { return __real_al(x) + 1; }\n\
         __attribute__((export_name(\"go\"))) int go(int a) { return al(a); }\n",
        &["-O0"],
    );
    let args: Vec<&OsStr> = [OsStr::new("--no-entry"), OsStr::new("--wrap=al"), object.as_os_str()].to_vec();
    let reference = function_names(&wasm_link(true, &args, &dir.join("ref.wasm")));
    assert_eq!(
        reference,
        [(0, "body".to_owned()), (1, "__wrap_al".to_owned()), (2, "go".to_owned())],
        "reference name section"
    );
    let bald = function_names(&wasm_link(false, &args, &dir.join("bald.wasm")));
    assert_eq!(bald, reference, "the aliased body keeps its own name under --wrap of the alias");
}

/// wasm-ld exports symbols in symbol-table insertion order, and `--wrap` only
/// remaps names to the existing symbols: the original definition of `other` keeps
/// its first-seen slot and is exported as `other` before the later `__wrap_other`,
/// giving `first other __wrap_other go`.
#[test]
fn wrapped_definition_export_keeps_its_first_seen_order() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let object = compile(
        dir,
        "api",
        "#define API __attribute__((visibility(\"default\")))\n\
         API int first(int x) { return x + 2; }\n\
         API int other(int x) { return x; }\n\
         API int __real_other(int);\n\
         API int __wrap_other(int x) { return __real_other(x) + 1; }\n\
         API int go(int a) { return other(a); }\n",
        &["-O1", "-fPIC"],
    );
    let args: Vec<&OsStr> =
        ["--experimental-pic", "-shared", "--wrap=other"].iter().map(OsStr::new).chain([object.as_os_str()]).collect();
    let reference = export_names(&wasm_link(true, &args, &dir.join("ref.wasm")));
    assert_eq!(reference, ["__wasm_call_ctors", "first", "other", "__wrap_other", "go"], "reference export order");
    let bald = export_names(&wasm_link(false, &args, &dir.join("bald.wasm")));
    assert_eq!(bald, reference, "the wrapped definition is exported in its first-seen slot");
}

/// The weak-import facts of `name` and of its library: (N_WEAK_REF shown by
/// `llvm-nm -m`, LC_LOAD_WEAK_DYLIB for `library`).
fn weak_import_state(image: &Path, name: &str, library: &str) -> (bool, bool) {
    let symbols = bald_test_support_macho::macho::objdump(&["--macho", "--syms"], image);
    let nm = Command::new("llvm-nm").arg("-m").arg(image).output().unwrap();
    let nm = String::from_utf8_lossy(&nm.stdout).into_owned();
    let line = nm
        .lines()
        .find(|line| line.contains("(undefined)") && line.split_whitespace().any(|word| word == name))
        .unwrap_or_else(|| panic!("no undefined {name}: {nm}\n{symbols}"));
    let headers = bald_test_support_macho::macho::objdump(&["--macho", "--private-headers"], image);
    let mut command = "";
    let mut weak_dylib = None;
    for line in headers.lines().map(str::trim) {
        if let Some(cmd) = line.strip_prefix("cmd ") {
            command = cmd.trim();
        } else if line.starts_with("name ") && line.contains(library) {
            weak_dylib = Some(command == "LC_LOAD_WEAK_DYLIB");
        }
    }
    (line.contains("weak external"), weak_dylib.unwrap_or_else(|| panic!("no load command for {library}: {headers}")))
}

/// The cached patch keeps the stale strong import and `LC_LOAD_DYLIB` (the
/// reverse edit, adding a dead strong reference, likewise leaves a stale weak
/// import). On an OS whose libp lacks `_pd0` (the reason for `weak_import`) the
/// patched executable fails to launch with a missing symbol instead of seeing
/// NULL. Classic dyld info and both arm64 and x86-64 behave the same.
#[test]
fn incremental_patch_recomputes_weak_import_after_a_dead_strong_reference_is_removed() {
    if !bald_test_support_macho::macho::have_tools() {
        eprintln!("skipping: Mach-O tools not available");
        return;
    }
    let t = bald_test_support_macho::macho::Md::new();
    let library = t.path("libp.tbd");
    std::fs::write(
        &library,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libp.dylib'\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _pd0 ]\n...\n",
    )
    .unwrap();
    let main = t.cc_with(
        "main.c",
        "extern int pd0 __attribute__((weak_import));\nint *pa = &pd0;\nint main(void) { return pa ? 1 : 0; }\n",
        &["-O1"],
    );
    let link = |out: &Path, cache: Option<&Path>, helper: &Path| {
        let mut command = Command::new(bald_executable());
        if let Some(cache) = cache {
            command.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", cache);
        } else {
            command.env("BALD_CACHE", "0");
        }
        let output = command
            .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-dead_strip"])
            .arg(&main)
            .arg(helper)
            .arg(&library)
            .arg("-o")
            .arg(out)
            .output()
            .unwrap();
        bald_test_support_macho::macho::assert_success(&output, "bald");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let cache = t.path("cache");
    std::fs::create_dir_all(t.path("cached")).unwrap();
    let cached = t.path("cached/out");
    let helper = t.cc_with("helper.c", "extern int pd0;\nint unused(void) { return pd0; }\n", &["-O1"]);
    link(&cached, Some(&cache), &helper);
    assert_eq!(weak_import_state(&cached, "_pd0", "libp.dylib"), (false, false), "a dead strong reference counts");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let helper = t.cc_with("helper.c", "int unused(void) { return 0; }\n", &["-O1"]);
    let stats = link(&cached, Some(&cache), &helper);
    let fresh = t.path("fresh");
    link(&fresh, None, &helper);
    assert_eq!(weak_import_state(&fresh, "_pd0", "libp.dylib"), (true, true), "full link after the edit");
    let reference = reference_lld_path(Flavor::Ld64Lld);
    if reference.exists() {
        let out = t.path("reference");
        let output = Command::new(reference)
            .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-dead_strip"])
            .arg(&main)
            .arg(&helper)
            .arg(&library)
            .arg("-o")
            .arg(&out)
            .output()
            .unwrap();
        bald_test_support_macho::macho::assert_success(&output, "ld64.lld");
        assert_eq!(weak_import_state(&out, "_pd0", "libp.dylib"), (true, true), "ld64.lld after the edit");
    }
    assert_eq!(
        weak_import_state(&cached, "_pd0", "libp.dylib"),
        (true, true),
        "the patched image keeps a stale strong import:\n{stats}"
    );
}

/// Explicit object exports keep the unwrapped body and spelling through
/// repeated partial links with `--wrap`.
#[test]
fn partial_wrap_preserves_explicit_export_names() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let obj = t.object(
        "wrapped-export",
        &Object {
            types: &[I32_RESULT],
            functions: &[("foo", 0, b"\0\x41\x01\x0b"), ("__wrap_foo", 0, b"\0\x41\x02\x0b")],
            ..Object::default()
        },
    );
    insert_section(&obj, 2, 7, vec(&[cat(&[&name("foo"), b"\0\0"])]));
    let direct = t.link(std::slice::from_ref(&obj), &["--wrap=foo"], "direct.wasm");
    let partial = t.link(&[obj], &["-r", "--wrap=foo"], "wrapped.o");
    let partial = t.link(&[partial], &["-r"], "wrapped-again.o");
    let out = t.link(&[partial], &[], "out.wasm");
    assert_eq!(execute(&out, "Object.keys(e)", "{}"), execute(&direct, "Object.keys(e)", "{}"));
    assert_eq!(execute(&out, "e.foo()", "{}"), 1);
    assert_eq!(execute(&direct, "e.foo()", "{}"), 1);
}

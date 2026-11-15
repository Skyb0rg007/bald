#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 33): wasm-ld personality links mixing
//! native objects, full/thin bitcode, archives and `--start-lib` groups with
//! COMDAT, weak and alias definitions, compared with the pinned LLD 23
//! wasm-ld.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, llvm-ar and the reference wasm-ld exist.
fn wasm_setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-ar"] {
        if !tool_available(tool) {
            eprintln!("skipping: {tool} not available");
            return None;
        }
    }
    if !reference_lld_path(Flavor::WasmLd).exists() {
        eprintln!("skipping: reference wasm-ld not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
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

/// Archives `members` into `dir/name`.
fn archive(dir: &Path, name: &str, members: &[PathBuf]) -> PathBuf {
    let path = dir.join(name);
    let output = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    path
}

/// Links with the reference wasm-ld or bald and returns the module bytes.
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

/// The payload of each section, with custom sections keyed by name.
fn sections(module: &[u8]) -> Vec<(u8, String, &[u8])> {
    let mut at = 8;
    let mut out = Vec::new();
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        let mut payload = at;
        let name = if id == 0 { wasm_name(module, &mut payload) } else { String::new() };
        out.push((id, name, &module[payload..end]));
        at = end;
    }
    out
}

/// The function exports of a module as `(name, function index)`, in
/// export-section order.
fn function_exports(module: &[u8]) -> Vec<(String, u64)> {
    let Some((_, _, payload)) = sections(module).into_iter().find(|(id, _, _)| *id == 7) else {
        return Vec::new();
    };
    let mut at = 0;
    let count = leb(payload, &mut at);
    let mut exports = Vec::new();
    for _ in 0..count {
        let name = wasm_name(payload, &mut at);
        let kind = payload[at];
        at += 1;
        let index = leb(payload, &mut at);
        if kind == 0 {
            exports.push((name, index));
        }
    }
    exports
}

/// The function names of the `name` section, by function index.
fn function_names(module: &[u8]) -> Vec<(u64, String)> {
    let Some((_, _, payload)) = sections(module).into_iter().find(|(id, name, _)| *id == 0 && name == "name") else {
        return Vec::new();
    };
    let mut at = 0;
    while at < payload.len() {
        let kind = payload[at];
        at += 1;
        let size = leb(payload, &mut at) as usize;
        let end = at + size;
        if kind == 1 {
            let count = leb(payload, &mut at);
            return (0..count)
                .map(|_| {
                    let index = leb(payload, &mut at);
                    (index, wasm_name(payload, &mut at))
                })
                .collect();
        }
        at = end;
    }
    Vec::new()
}

/// The `name` section names of the functions in the element segments, in
/// table order.
fn table_function_names(module: &[u8]) -> Vec<String> {
    let names = function_names(module);
    let Some((_, _, payload)) = sections(module).into_iter().find(|(id, _, _)| *id == 9) else {
        return Vec::new();
    };
    let mut at = 0;
    let segments = leb(payload, &mut at);
    let mut out = Vec::new();
    for _ in 0..segments {
        let flags = leb(payload, &mut at);
        assert_eq!(flags, 0, "only active table-0 segments are expected");
        // The offset expression: `i32.const N` or `global.get N`, then `end`.
        at += 1;
        leb(payload, &mut at);
        assert_eq!(payload[at], 0x0b);
        at += 1;
        let count = leb(payload, &mut at);
        for _ in 0..count {
            let index = leb(payload, &mut at);
            let name = names.iter().find(|(i, _)| *i == index).map_or_else(|| format!("#{index}"), |(_, n)| n.clone());
            out.push(name);
        }
    }
    out
}

/// Severity: wrong-output. Input: compiler-generated (round-33 wasm-ld
/// native/bitcode mixing fuzzer: an `--export-all`/`--export-dynamic` C++
/// program linked as `lib.a t0.o rtc.o` and `--start-lib t1.o --end-lib
/// t0.o`, where the earlier library member defines a weak hook or an inline
/// function that the program's own object defines too and the member is never
/// extracted).
///
/// wasm-ld 23 adds every definition of an archive member (or `--start-lib`
/// object) to the symbol table as a lazy symbol when it reads the library; an
/// object read later that defines the same name takes over that symbol
/// entry, so the name keeps the position the library gave it. Exports, which
/// follow the symbol-table order, list `hook` before the object's earlier
/// `first`: `hook first second`. docs/compatibility.md promises wasm-ld's
/// first-seen export order. Bald ranks the name by the native object that
/// finally defines it and exports `first hook second` (the round-4 repair
/// `archive_member_symbols_take_their_position_when_the_archive_is_read`
/// covers members that are extracted, not a lazy name that a later native
/// object defines; a later bitcode object already keeps the lazy position).
/// The export section order changes for `--export-dynamic`, `--export-all`,
/// `--export=` lists and `-shared` side modules, so JS glue that indexes
/// `WebAssembly.Module.exports()` and module-signature checks see a
/// different module. Likely the wasm symbol-order / export-order code that
/// ranks names by their defining input (`crates/bald-wasm-load-order`,
/// `crates/bald-wasm-image-sections/src/export_order.rs`).
#[test]
fn lld_unextracted_library_member_gives_a_later_definition_its_export_position() {
    let Some(temp) = wasm_setup() else { return };
    let dir = temp.path();
    let flags = ["-O1", "-fvisibility=default"];
    let main = wasm_compile(
        dir,
        "m",
        "int first(void) { return 1; }\n\
         __attribute__((weak)) int hook(void) { return 5; }\n\
         int second(void) { return 2; }\n",
        &flags,
    );
    let member = wasm_compile(
        dir,
        "l",
        "__attribute__((weak)) int hook(void) { return 6; }\nint lonly(void) { return 3; }\n",
        &flags,
    );
    let library = archive(dir, "l.a", std::slice::from_ref(&member));
    for (mode, inputs) in [
        ("archive", vec![library.into_os_string(), main.clone().into_os_string()]),
        ("start-lib", vec!["--start-lib".into(), member.into_os_string(), "--end-lib".into(), main.into_os_string()]),
    ] {
        let mut args: Vec<&OsStr> = ["--no-entry", "--export-dynamic"].iter().map(OsStr::new).collect();
        args.extend(inputs.iter().map(|input| input.as_os_str()));
        let names = |module: &[u8]| function_exports(module).into_iter().map(|(name, _)| name).collect::<Vec<_>>();
        let reference = names(&wasm_link(true, &args, &dir.join("ref.wasm")));
        assert_eq!(reference, ["hook", "first", "second"], "{mode}");
        let bald = names(&wasm_link(false, &args, &dir.join("bald.wasm")));
        assert_eq!(bald, reference, "{mode}: export order");
    }
}

/// Severity: wrong-output. Input: compiler-generated (round-33 wasm-ld
/// native/bitcode mixing fuzzer: `-flto`/`-flto=thin -fPIC` C/C++ objects
/// sharing a hidden global and an `__attribute__((alias))` entry point, the
/// glibc/musl `strong_alias` idiom, linked into a `-shared --experimental-pic`
/// side module).
///
/// wasm-ld 23 marks a bitcode symbol visible to regular objects only when a
/// native object uses it, it is exported, or it must not be stripped; an
/// undefined reference from another bitcode module of a `-shared` link does
/// not make it visible (`-r=b.o,greeting,` in `--save-temps` resolutions). LTO
/// therefore internalizes the hidden `greeting` and folds its constant
/// pointer into the code, so the side module has no data relocations and no
/// `__wasm_apply_data_relocs` export; likewise it internalizes a hidden alias
/// `al` into its aliasee and names the address-taken function `impl`. Bald
/// passes every public undefined bitcode reference of a `-shared` link to LTO
/// as visible to regular objects (`-r=b.o,greeting,x`;
/// `crates/bald-wasm-lto/src/lto.rs`, `opts.shared() && kind == 0x300`), so
/// hidden definitions used across bitcode modules stay global: the side
/// module keeps the pointer in memory, gains a `__wasm_apply_data_relocs`
/// export that the dynamic loader must call, and names the aliased body `al`
/// in the `name` section (stack traces, debuggers, profilers).
#[test]
fn lld_shared_lto_bitcode_reference_does_not_keep_a_hidden_definition_global() {
    let Some(temp) = wasm_setup() else { return };
    let dir = temp.path();
    let pr = "__attribute__((import_module(\"env\"), import_name(\"pr\"))) void pr(const char *);\n";
    for lto in ["-flto", "-flto=thin"] {
        let flags = ["-O2", "-fPIC", lto];
        let link = |reference: bool, inputs: &[&PathBuf]| {
            let mut args = vec![OsStr::new("-shared"), OsStr::new("--experimental-pic")];
            args.extend(inputs.iter().map(|input| input.as_os_str()));
            wasm_link(reference, &args, &dir.join(if reference { "ref.wasm" } else { "bald.wasm" }))
        };

        let main = wasm_compile(
            dir,
            "a",
            &format!(
                "{pr}const char *greeting = \"hello\";\n\
                 void other(void);\n\
                 __attribute__((export_name(\"go\"))) int go(void) {{ pr(greeting); other(); return 0; }}\n"
            ),
            &flags,
        );
        let other = wasm_compile(
            dir,
            "b",
            &format!("{pr}extern const char *greeting;\nvoid other(void) {{ pr(greeting); }}\n"),
            &flags,
        );
        let names = |module: &[u8]| function_exports(module).into_iter().map(|(name, _)| name).collect::<Vec<_>>();
        let reference = names(&link(true, &[&main, &other]));
        assert_eq!(reference, ["__wasm_call_ctors", "go"], "{lto}");
        assert_eq!(names(&link(false, &[&main, &other])), reference, "{lto}: side-module exports");
        let native = wasm_compile(
            dir,
            "native-use",
            &format!("{pr}extern const char *greeting;\nvoid other(void) {{ pr(greeting); }}\n"),
            &["-O2", "-fPIC"],
        );
        let reference = names(&link(true, &[&main, &native]));
        assert!(
            reference.iter().any(|name| name == "__wasm_apply_data_relocs"),
            "{lto}: a native reference needs storage"
        );
        assert_eq!(names(&link(false, &[&main, &native])), reference, "{lto}: preserve native-visible data");

        let main = wasm_compile(
            dir,
            "c0",
            &format!(
                "{pr}__attribute__((noinline)) void impl(void) {{ pr(\"impl\"); }}\n\
                 void al(void) __attribute__((alias(\"impl\")));\n\
                 __attribute__((export_name(\"go\"))) int go(void) {{\n\
                   static void (*volatile p)(void) = al;\n\
                   p();\n\
                   return 0;\n\
                 }}\n"
            ),
            &flags,
        );
        let other = wasm_compile(
            dir,
            "c1",
            "extern void al(void);\nvoid ent1(void) { static void (*volatile p)(void) = al; p(); }\n",
            &flags,
        );
        let reference = table_function_names(&link(true, &[&main, &other]));
        assert_eq!(reference, ["impl"], "{lto}");
        assert_eq!(table_function_names(&link(false, &[&main, &other])), reference, "{lto}: aliased body name");
    }
}

/// Compiles C++ `source` for wasm32 with `flags` into `dir/name.o`.
fn wasm_compile_cxx(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let cpp = dir.join(format!("{name}.cpp"));
    std::fs::write(&cpp, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang++")
        .args(["--target=wasm32-unknown-unknown", "-c"])
        .args(flags)
        .arg(&cpp)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Whether `needle` occurs in `haystack`.
fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle.as_bytes())
}

/// Severity: rejection. Input: compiler-generated (round-33 wasm-ld
/// native/bitcode mixing fuzzer: a freestanding C++ program linked as
/// `t2.o lib.a t0.o`, where `t2.o` calls into the archive member and both
/// the member and the later `t0.o` instantiate the same `inline` function;
/// plain `-O0`..`-O2` objects, no LTO).
///
/// wasm-ld 23 extracts an archive member while it reads the archive when an
/// earlier object already needs one of its definitions, so the member's
/// COMDAT groups are seen before those of any object after the archive: the
/// member keeps `_Z3inlv`, the later object's copy is discarded, and its call
/// binds to the member's definition (the program prints `inl@b`). Bald
/// resolves the later object's call to the object's own, discarded COMDAT
/// copy and refuses the link with `reference to discarded COMDAT local
/// symbol _Z3inlv` (`crates/bald-wasm-gc-walk/src/lib.rs`), with and
/// without `--gc-sections`, for an archive and for `--start-lib`. The same
/// link with either object as bitcode, or with the member as a plain object,
/// links; non-COMDAT weak definitions in the same layout resolve correctly.
/// Data COMDATs fail the same way (`inline const char *iv` gives `... local
/// symbol iv`). Any C++ program whose startup or earlier object pulls a
/// library member that shares an inline function, inline variable, template
/// or vtable with a later object fails to link.
#[test]
fn lld_archive_member_extracted_while_reading_keeps_its_comdat_for_a_later_object() {
    let Some(temp) = wasm_setup() else { return };
    if !tool_available("clang++") {
        eprintln!("skipping: clang++ not available");
        return;
    }
    let dir = temp.path();
    let pr = "extern \"C\" __attribute__((import_module(\"env\"), import_name(\"pr\"))) void pr(const char *);\n";
    let flags = ["-O1"];
    let later = wasm_compile_cxx(
        dir,
        "a",
        &format!(
            "{pr}inline __attribute__((noinline)) void inl() {{ pr(\"inl@a\"); }}\n\
             extern \"C\" void other();\n\
             extern \"C\" __attribute__((export_name(\"go\"))) int go() {{ inl(); other(); return 0; }}\n"
        ),
        &flags,
    );
    let member = wasm_compile_cxx(
        dir,
        "b",
        &format!(
            "{pr}inline __attribute__((noinline)) void inl() {{ pr(\"inl@b\"); }}\n\
             extern \"C\" void other() {{ inl(); }}\n"
        ),
        &flags,
    );
    let first = wasm_compile_cxx(
        dir,
        "c",
        "extern \"C\" void other();\nextern \"C\" void (*volatile keep)() = other;\n",
        &flags,
    );
    let library = archive(dir, "lib.a", std::slice::from_ref(&member));
    for (mode, inputs) in [
        ("archive", vec![first.as_os_str(), library.as_os_str(), later.as_os_str()]),
        (
            "start-lib",
            vec![
                first.as_os_str(),
                OsStr::new("--start-lib"),
                member.as_os_str(),
                OsStr::new("--end-lib"),
                later.as_os_str(),
            ],
        ),
    ] {
        let mut args = vec![OsStr::new("--no-entry")];
        args.extend(inputs);
        let reference = wasm_link(true, &args, &dir.join("ref.wasm"));
        assert!(
            contains(&reference, "inl@b") && !contains(&reference, "inl@a"),
            "{mode}: wasm-ld keeps the member's copy"
        );
        let bald = wasm_link(false, &args, &dir.join("bald.wasm"));
        assert!(contains(&bald, "inl@b") && !contains(&bald, "inl@a"), "{mode}: bald keeps the member's copy");
    }
}

#![cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::support::{archive, function_names, leb, sections, wasm_compile, wasm_link, wasm_name};
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

/// A scratch directory, when clang, llvm-ar and the reference wasm-ld exist.
fn wasm_setup() -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-ar"] {
        if !available(tool) {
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

/// wasm-ld 23 adds every definition of an archive member (or `--start-lib`
/// object) to the symbol table as a lazy symbol when it reads the library; an
/// object read later that defines the same name takes over that symbol entry,
/// so the name keeps the position the library gave it. Exports, which follow
/// the symbol-table order, list `hook` before the object's earlier `first`:
/// `hook first second`.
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

/// wasm-ld 23 marks a bitcode symbol visible to regular objects only when a
/// native object uses it, it is exported, or it must not be stripped; an
/// undefined reference from another bitcode module of a `-shared` link does not
/// make it visible (`-r=b.o,greeting,` in `--save-temps` resolutions). LTO
/// therefore internalizes the hidden `greeting` and folds its constant pointer
/// into the code, so the side module has no data relocations and no
/// `__wasm_apply_data_relocs` export; likewise it internalizes a hidden alias
/// `al` into its aliasee and names the address-taken function `impl`.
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

/// wasm-ld 23 extracts an archive member while it reads the archive when an
/// earlier object already needs one of its definitions, so the member's COMDAT
/// groups are seen before those of any object after the archive: the member
/// keeps `_Z3inlv`, the later object's copy is discarded, and its call binds to
/// the member's definition (the program prints `inl@b`).
#[test]
fn lld_archive_member_extracted_while_reading_keeps_its_comdat_for_a_later_object() {
    let Some(temp) = wasm_setup() else { return };
    if !available("clang++") {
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

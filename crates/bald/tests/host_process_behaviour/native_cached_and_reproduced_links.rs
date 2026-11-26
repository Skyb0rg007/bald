#![cfg(target_os = "linux")]
//! Native input names through warm relinks and `--reproduce` archives.

use crate::native_links::{NativeLinks, bytes, contains, joined, ok, read};
use bald_test_support_host_tools::have;
use bald_test_support_lld::Flavor;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn native_inputs_keep_warm_and_cold_images_equal() {
    if !have(&["clang"]) {
        return;
    }
    let t = NativeLinks::new();
    let cache = t.root().join("cache");
    let oso_prefix = joined(&[bytes(t.root()), b"/"]);
    let oso_prefix = oso_prefix.to_str().unwrap();
    let cases = [
        (
            Flavor::LldLink,
            "x86_64-windows-msvc",
            ".text\n.globl entry\nentry: ret\n",
            &["/entry:entry", "/subsystem:console", "/nodefaultlib", "/manifest:no", "/timestamp:0", "/incremental"][..],
            &["/out:pe.exe"][..],
            "pe.exe",
            &[][..],
        ),
        (
            Flavor::Ld64Lld,
            "x86_64-apple-macosx11.0",
            ".text\n.globl _entry\n_entry: ret\n",
            &["-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-dylib", "-no_uuid", "--incremental"],
            &["-oso_prefix", oso_prefix, "-o", "macho.dylib"],
            "macho.dylib",
            &["-g"],
        ),
    ];
    for (flavor, target, source, flags, outputs, output, obj_flags) in cases {
        let name = [b"cached-", flavor.name().as_bytes(), b"\xff.o"].concat();
        let obj = t.obj(&name, source.as_bytes(), target, obj_flags);
        let link = |warm: bool| {
            let mut command = t.linker(flavor, false);
            if warm {
                command.env("BALD_CACHE", &cache);
            }
            ok(command.args(flags).args(outputs).arg(&obj));
            read(&t.root().join(output))
        };
        let expected = link(false);
        for _ in 0..2 {
            assert_eq!(link(true), expected, "{flavor:?}");
        }
        t.obj(&name, source.replace("ret", "nop; ret").as_bytes(), target, obj_flags);
        let edited = link(true);
        assert_eq!(link(false), edited, "{flavor:?}");
    }
    let obj = t.native(b"cached-wasm\xff.o");
    let wasm_cache = t.root().join("wasm-cache");
    let link = |warm: bool| {
        let mut command = t.linker(Flavor::WasmLd, false);
        if warm {
            command.env("BALD_CACHE", &wasm_cache);
        }
        ok(command.args(["--no-entry", "--export=selected", "--incremental"]).arg(&obj).args(["-o", "wasm.wasm"]));
        read(&t.root().join("wasm.wasm"))
    };
    t.cc("wasm-cache.c", "int selected(void) { return 11; }\n", "wasm32", &[], &obj);
    let expected = link(false);
    for _ in 0..2 {
        assert_eq!(link(true), expected);
    }
    t.cc("wasm-cache.c", "int selected(void) { return 22; }\n", "wasm32", &[], &obj);
    let edited = link(true);
    assert_eq!(link(false), edited);
}

/// Every file under `dir`.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[test]
fn reproducer_native_names_are_distinct_and_replayable() {
    if !have(&["clang", "tar"]) {
        return;
    }
    let t = NativeLinks::new();
    let quoted_name = b"quoted space\\\xff\".o";
    for (flavor, target, flags, symbol) in [
        (Flavor::LdLld, "x86_64-linux-gnu", &["-r"][..], "selected"),
        (
            Flavor::Ld64Lld,
            "x86_64-apple-macosx11.0",
            &["-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-dylib"],
            "_selected",
        ),
    ] {
        let source = format!(".text\n.globl {symbol}\n{symbol}: ret\n");
        let one = t.obj(b"input\xff.o", source.as_bytes(), target, &[]);
        let two = t.obj("input\u{fffd}.o".as_bytes(), source.replace("selected", "decoy").as_bytes(), target, &[]);
        let three = t.obj(quoted_name, source.replace("selected", "quoted").as_bytes(), target, &[]);
        ok(t.linker(flavor, false).args(flags).args([&one, &two, &three]).args(["--reproduce=repro.tar", "-o", "out"]));
        let replay = t.root().join(format!("replay-{}", flavor.name()));
        std::fs::create_dir(&replay).unwrap();
        ok(Command::new("tar").arg("-xf").arg(t.root().join("repro.tar")).arg("-C").arg(&replay));
        let names: Vec<PathBuf> = files(&replay);
        for suffix in [b"input\xff.o".as_slice(), "input\u{fffd}.o".as_bytes(), quoted_name] {
            let count = names.iter().filter(|name| bytes(name).ends_with(suffix)).count();
            assert_eq!(count, 1, "{flavor:?} {}: {names:?}", suffix.escape_ascii());
        }
        let response = read(&replay.join("repro/response.txt"));
        assert!(!contains(&response, b"--bald-internal-"), "{flavor:?}");
        ok(t.linker(flavor, false).current_dir(replay.join("repro")).arg("@response.txt"));
    }
}

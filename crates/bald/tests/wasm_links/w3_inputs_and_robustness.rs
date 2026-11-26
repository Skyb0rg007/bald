//! Response files, drivers, WASI, damaged inputs and reproduction archives.
#![cfg(target_os = "linux")]

use crate::w3_support::{W, p, run_command, run_ok, tool};
use bald_test_support_base::bald_executable;
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;
use std::process::Command;

const BALD: Linker = Linker::Bald;

#[test]
fn response_files_and_library_search() {
    let Some(t) = W::new() else { return };
    let a = t.obj("input with spaces", "extern int helper(void); int result(void) { return helper(); }", &[]);
    let b = t.obj("b", "int helper(void) { return 42; }", &[]);
    t.archive("libhelper.a", &[&b]);
    let out = t.path("response.wasm");
    let rsp = t.path("args.rsp");
    std::fs::write(
        &rsp,
        format!("--no-entry --export=result \"{}\" -L \"{}\" -lhelper -o \"{}\"", p(&a), p(t.dir()), p(&out)),
    )
    .unwrap();
    t.run_ok(BALD, &[&format!("@{}", p(&rsp))]);
    assert_eq!(t.execute(&out, "e.result()"), 42);
}

#[test]
fn clang_driver_links_with_bald() {
    let Some(t) = W::new() else { return };
    let c = t.path("driver.c");
    std::fs::write(&c, "int result(void) { return 42; }").unwrap();
    let out = t.path("driver.wasm");
    run_ok(
        Command::new("clang")
            .args(["--target=wasm32-unknown-unknown", "-nostdlib"])
            .arg(format!("-fuse-ld={}", bald_executable().display()))
            .args(["-Wl,--no-entry", "-Wl,--export=result"])
            .arg(&c)
            .arg("-o")
            .arg(&out)
            .env("BALD_CACHE", "0"),
    );
    assert_eq!(t.execute(&out, "e.result()"), 42);
}

#[test]
fn wasi_command_runs_under_node() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "wasi",
        r#"typedef unsigned int u32;
struct iovec { const char *ptr; u32 len; };
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
extern u32 fd_write(u32, const struct iovec*, u32, u32*);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
extern void proc_exit(u32);
void _start(void) {
    struct iovec v = {"hello from bald wasm\n", 21};
    u32 written = 0;
    u32 error = fd_write(1, &v, 1, &written);
    proc_exit(error || written != 21);
}"#,
        &[],
    );
    let js = "const fs = require('fs'); const {WASI} = require('wasi');\
              const wasi = new WASI({version: 'preview1', args: [], env: {}, returnOnExit: true});\
              const module = new WebAssembly.Module(fs.readFileSync(process.argv[1]));\
              const instance = new WebAssembly.Instance(module, {wasi_snapshot_preview1: wasi.wasiImport});\
              process.exitCode = wasi.start(instance);";
    for linker in LINKERS {
        let out = t.path("wasi.wasm");
        t.run_ok(linker, &[p(&a), "-o", p(&out)]);
        assert_eq!(run_ok(Command::new("node").arg("-e").arg(js).arg(&out)).stdout, "hello from bald wasm\n");
    }
}

#[test]
fn data_addends_and_alignment() {
    let Some(t) = W::new() else { return };
    let a = t.obj("a", "extern int array[4]; int *p = &array[2]; int result(void) { return *p; }", &[]);
    let b = t.obj("b", "__attribute__((aligned(64))) int array[4] = {1,2,42,4};", &[]);
    t.compare(&[&a, &b], &["--export=result"], "e.result()", json!(42));
}

#[test]
fn function_address_in_code() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "a",
        "extern int apply(int (*)(int)); extern int twice(int); int result(void) { return apply(twice); }",
        &[],
    );
    let b = t.obj("b", "int twice(int x) { return x*2; } int apply(int (*f)(int)) { return f(21); }", &[]);
    t.compare(&[&a, &b], &["--export=result"], "e.result()", json!(42));
}

#[test]
fn mutated_inputs_never_panic() {
    let Some(t) = W::new() else { return };
    let a = t.obj("a", "int x=42; int result(void) { return x; }", &[]);
    let data = std::fs::read(&a).unwrap();
    let bad = t.path("mutated.o");
    let out = t.path("mutated.wasm");
    for offset in 0..data.len() {
        let mut mutated = data.clone();
        mutated[offset] ^= 0xff;
        std::fs::write(&bad, &mutated).unwrap();
        let result = t.run(BALD, &["--no-entry", "--export=result", p(&bad), "-o", p(&out)]);
        assert!(!result.stderr.contains("panicked"), "offset {offset}: {}", result.stderr);
        assert!(result.code.is_some(), "crash at offset {offset}");
    }
}

#[test]
fn malformed_object_diagnostic_names_input() {
    let Some(t) = W::new() else { return };
    let bad = t.path("offending-input.o");
    std::fs::write(&bad, b"\0asm\x01\0\0\0\x01").unwrap();
    let output = t.path("previous.wasm");
    std::fs::write(&output, b"previous output").unwrap();
    let result = t.run(BALD, &["--no-entry", p(&bad), "-o", p(&output)]);
    assert!(result.failed());
    assert!(result.stderr.contains(p(&bad)), "{}", result.stderr);
    assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
}

#[test]
fn truncated_archive_headers_preserve_output() {
    let Some(t) = W::new() else { return };
    let header = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "broken.o/", 0, 0, 0, 644, 0);
    let archive = t.path("broken.a");
    let output = t.path("previous.wasm");
    for magic in ["!<arch>\n", "!<thin>\n"] {
        for size in 1..60 {
            std::fs::write(&archive, format!("{magic}{}", &header[..size])).unwrap();
            for linker in LINKERS {
                std::fs::write(&output, b"previous output").unwrap();
                let result = t.run(linker, &["--no-entry", p(&archive), "-o", p(&output)]);
                assert!(result.failed(), "{magic:?} {size} {linker:?}: {}", result.stderr);
                assert!(!result.stderr.contains("panicked"), "{}", result.stderr);
                assert!(!result.stderr.trim().is_empty(), "{magic:?} {size} {linker:?}");
                assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
            }
        }
    }
}

#[test]
fn truncated_inputs_never_panic() {
    let Some(t) = W::new() else { return };
    let a = t.obj("a", "int result(void) { return 42; }", &[]);
    let data = std::fs::read(&a).unwrap();
    let bad = t.path("bad.o");
    let out = t.path("bad.wasm");
    for length in 0..data.len() {
        std::fs::write(&bad, &data[..length]).unwrap();
        let result = t.run(BALD, &["--no-entry", "--export=result", p(&bad), "-o", p(&out)]);
        assert!(!result.stderr.contains("panicked"), "length {length}: {}", result.stderr);
        // Truncation exactly after linking metadata may remove only optional
        // custom sections, leaving a legitimate smaller object.
        if result.ok() {
            assert_eq!(t.execute(&out, "e.result()"), 42, "length {length}");
        }
    }
}

#[test]
fn reproduction_archives_replay_with_either_response_quoting() {
    let Some(t) = W::with(&["tar"]) else { return };
    let obj = t.obj("input with spaces", "int result(void){return 42;}", &[]);
    let saved = obj.with_extension("saved");
    for quoting in ["posix", "windows"] {
        let archive = t.path(&format!("{quoting}.tar"));
        let out = t.path(&format!("{quoting}.wasm"));
        let response = t.path(&format!("{quoting}.rsp"));
        std::fs::write(&response, format!("--no-entry --export=result \"{}\" -o \"{}\"", p(&obj), p(&out))).unwrap();
        let quoting_flag = format!("--rsp-quoting={quoting}");
        t.run_ok(BALD, &[&quoting_flag, "--reproduce", p(&archive), &format!("@{}", p(&response))]);
        assert_eq!(t.execute(&out, "e.result()"), 42);
        let extracted = t.path(&format!("{quoting}-extracted"));
        std::fs::create_dir(&extracted).unwrap();
        tool("tar", &["-xf", p(&archive), "-C", p(&extracted)]);
        let root = extracted.join(quoting);
        std::fs::rename(&obj, &saved).unwrap();
        let result = run_command(BALD.command().current_dir(&root).args([&quoting_flag, "@response.txt"]));
        std::fs::rename(&saved, &obj).unwrap();
        assert!(result.ok(), "{}", result.stderr);
        assert_eq!(t.execute(&root.join(out.file_name().unwrap()), "e.result()"), 42);
    }
    let missing = t.obj("missing", "extern int absent(void); int result(void){return absent();}", &[]);
    let archive = t.path("failure.tar");
    let failed = t.run(
        BALD,
        &[
            "--no-entry",
            "--export=result",
            &format!("--reproduce={}", p(&archive)),
            p(&missing),
            "-o",
            p(&t.path("x.wasm")),
        ],
    );
    assert!(!failed.ok());
    assert!(archive.is_file());
}

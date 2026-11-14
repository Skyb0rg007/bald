#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 32): wasm-ld personality LTO with
//! shared memory, threads and TLS, compared with the pinned LLD 23 wasm-ld.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang and the reference wasm-ld exist.
fn wasm_setup() -> Option<tempfile::TempDir> {
    if !tool_available("clang") {
        eprintln!("skipping: clang not available");
        return None;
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
        .args(["--target=wasm32-unknown-unknown", "-O2", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

/// Links with the reference wasm-ld or bald.
fn wasm_link(reference: Option<&Path>, args: &[&str], object: &Path, out: &Path) -> Output {
    let mut command = if let Some(reference) = reference {
        Command::new(reference)
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm").arg("--lto-library").arg(clang_path("-print-file-name=libLTO.so"));
        command
    };
    command.args(args).arg(object).arg("-o").arg(out).output().unwrap()
}

fn clang_path(option: &str) -> PathBuf {
    let output = Command::new("clang").arg(option).output().unwrap();
    assert!(output.status.success(), "clang {option}: {}", String::from_utf8_lossy(&output.stderr));
    let path = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
    assert!(path.is_file(), "clang {option} returned unavailable tool {}", path.display());
    path
}

/// Severity: rejection. Input: compiler-generated (round-32 probing of
/// `clang -flto -pthread` style links: `-matomics -mbulk-memory` bitcode with
/// `_Thread_local` data, linked with `--shared-memory` and the documented
/// `--lto-partitions=N` LTO control).
///
/// With `--lto-partitions=2` the LTO module is split so that one partition
/// defines the TLS variable and uses it, while the other partition only
/// carries an unused external declaration of it. That partition has no
/// function with the `atomics` feature, so the WebAssembly backend strips
/// `thread_local` from it and the compiled object holds a plain (non-TLS)
/// undefined data symbol that no relocation uses. wasm-ld 23 accepts the
/// link (the unused undefined binds to the TLS definition) and the module
/// runs. Bald's data TLS check (`check_data_tls`) only lets a non-TLS
/// undefined bind a TLS definition when GOT relocations use it, so an
/// unused declaration fails the link with "TLS attribute mismatch for
/// value": partitioned LTO links of threaded programs with TLS are
/// refused. Likely
/// `crates/bald-wasm-resolution/src/link.rs` (`check_data_tls`/`got_only`).
#[test]
fn lld_partitioned_lto_accepts_an_unused_non_tls_declaration_of_a_tls_variable() {
    let Some(dir) = wasm_setup() else { return };
    let dir = dir.path();
    let object = wasm_compile(
        dir,
        "counter",
        "_Thread_local int value = 7;\nint bump(void) { return ++value; }\n",
        &["-flto", "-matomics", "-mbulk-memory"],
    );
    let args = ["--no-entry", "--export=bump", "--shared-memory", "--max-memory=131072", "--lto-partitions=2"];
    let pinned = reference_lld_path(Flavor::WasmLd);
    let matching = clang_path("-print-prog-name=wasm-ld");
    let pinned_out = dir.join("pinned.wasm");
    let reference = wasm_link(Some(&pinned), &args, &object, &pinned_out);
    assert!(reference.status.success(), "pinned wasm-ld failed: {}", String::from_utf8_lossy(&reference.stderr));
    // LLVM22's functionless partition explicitly disallows shared memory;
    // LLVM23 no longer emits that restriction. Compare Bald with Clang's
    // own linker/backend before isolating the unused TLS-declaration check.
    let reference = wasm_link(Some(&matching), &args, &object, &dir.join("matching.wasm"));
    let bald = wasm_link(None, &args, &object, &dir.join("bald-strict.wasm"));
    assert_eq!(bald.status.success(), reference.status.success(), "{}", String::from_utf8_lossy(&bald.stderr));
    if !reference.status.success() {
        for output in [&reference, &bald] {
            assert!(String::from_utf8_lossy(&output.stderr).contains("--shared-memory is disallowed"), "{output:?}");
        }
    }
    let mut images = vec![pinned_out];
    for (mode, flags) in
        [("one", vec!["--lto-partitions=1"]), ("two", vec!["--lto-partitions=2", "--no-check-features"])]
    {
        let mut args = args[..4].to_vec();
        args.extend(flags);
        for (name, linker) in [("matching", Some(matching.as_path())), ("bald", None)] {
            let image = dir.join(format!("{name}-{mode}.wasm"));
            let output = wasm_link(linker, &args, &object, &image);
            assert!(output.status.success(), "{name}/{mode}: {}", String::from_utf8_lossy(&output.stderr));
            images.push(image);
        }
    }
    if tool_available("node") {
        for image in images {
            let output = Command::new("node")
                .args([
                    "-e",
                    r#"
const fs=require('fs'), assert=require('assert');
const bytes=fs.readFileSync(process.argv[1]);
assert(WebAssembly.validate(bytes));
const instance=new WebAssembly.Instance(new WebAssembly.Module(bytes));
assert(instance.exports.memory.buffer instanceof SharedArrayBuffer);
assert.equal(instance.exports.bump(),8); assert.equal(instance.exports.bump(),9);
"#,
                ])
                .arg(image)
                .output()
                .unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        }
    } else {
        eprintln!("runtime verification unavailable: node missing; all link controls checked");
    }
}

#![cfg(target_os = "linux")]
//! WebAssembly audit regressions (round 6): wasm-ld personality against the
//! pinned wasm-ld 23, covering threads/TLS, exceptions, SjLj, PIC, tables,
//! memory options, `--wrap` and the undefined-symbol policies.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang and the reference wasm-ld exist.
fn setup() -> Option<tempfile::TempDir> {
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
fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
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

/// Runs the reference wasm-ld (`reference`) or bald's wasm-ld personality
/// on `args` and `inputs`, writing `out`.
fn link(reference: bool, args: &[&str], inputs: &[PathBuf], out: &Path) -> Output {
    let mut command = if reference {
        Command::new(reference_lld_path(Flavor::WasmLd))
    } else {
        let mut command = Command::new(bald_executable());
        command.env("BALD_CACHE", "0").arg("--wasm");
        command
    };
    command.args(args).args(inputs).arg("-o").arg(out).output().unwrap()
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

fn name(bytes: &[u8], at: &mut usize) -> String {
    let length = leb(bytes, at) as usize;
    let text = String::from_utf8_lossy(&bytes[*at..*at + length]).into_owned();
    *at += length;
    text
}

/// The function imports (`module.field`), in order.
fn function_imports(module: &[u8]) -> Vec<String> {
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        if id != 2 {
            at += size;
            continue;
        }
        let mut imports = Vec::new();
        let count = leb(module, &mut at);
        for _ in 0..count {
            let module_name = name(module, &mut at);
            let field = name(module, &mut at);
            let kind = module[at];
            at += 1;
            match kind {
                0 | 4 => {
                    if kind == 4 {
                        at += 1;
                    }
                    leb(module, &mut at);
                }
                1 => {
                    at += 1;
                    let flags = module[at];
                    at += 1;
                    leb(module, &mut at);
                    if flags & 1 != 0 {
                        leb(module, &mut at);
                    }
                }
                2 => {
                    let flags = module[at];
                    at += 1;
                    leb(module, &mut at);
                    if flags & 1 != 0 {
                        leb(module, &mut at);
                    }
                }
                3 => at += 2,
                _ => panic!("unknown import kind {kind}"),
            }
            if kind == 0 {
                imports.push(format!("{module_name}.{field}"));
            }
        }
        return imports;
    }
    Vec::new()
}

/// Severity: rejection. Input: compiler-generated.
///
/// wasm-ld `--wrap=X` replaces every reference to `X` with the symbol
/// `__wrap_X`. That symbol is a fresh undefined function: the
/// `import_module`/`import_name` attributes of the original `X` references
/// are not carried over, so when nothing defines `__wrap_X` and undefined
/// symbols are allowed (the embedder supplies the wrapper), wasm-ld 23 links
/// and imports it as `env.__wrap_X`. bald renames the object's reference
/// but keeps its explicit import module, then compares it with the module of
/// the synthesized wrapper (`env`) and refuses the link with "import module
/// mismatch for symbol: __wrap_X ... defined as env in <wrapper for X>".
/// Found by wrapping wasi-libc's `__imported_wasi_snapshot_preview1_fd_write`
/// (declared `import_module("wasi_snapshot_preview1"), import_name("fd_write")`)
/// so that the host can intercept output; the same rejection happens with
/// `--import-undefined --unresolved-symbols=ignore-all` and with `-r`.
#[test]
fn wrapped_explicit_import_reaches_host_wrapper() {
    let Some(dir) = setup() else {
        return;
    };
    let object = compile(
        dir.path(),
        "w",
        "int __imported_wasi_snapshot_preview1_fd_write(int, int, int, int)\n\
         \x20   __attribute__((__import_module__(\"wasi_snapshot_preview1\"), __import_name__(\"fd_write\")));\n\
         int write_all(int fd, int iov, int n, int out) {\n\
         \x20   return __imported_wasi_snapshot_preview1_fd_write(fd, iov, n, out);\n\
         }\n",
        &["-O2"],
    );
    let args =
        ["--no-entry", "--export=write_all", "--allow-undefined", "--wrap=__imported_wasi_snapshot_preview1_fd_write"];
    let inputs = [object];
    let mut modules = Vec::new();
    for reference in [true, false] {
        let out = dir.path().join(if reference { "ref.wasm" } else { "bald.wasm" });
        let output = link(reference, &args, &inputs, &out);
        assert!(
            output.status.success(),
            "{}: {}",
            if reference { "reference" } else { "bald" },
            String::from_utf8_lossy(&output.stderr)
        );
        modules.push(function_imports(&std::fs::read(&out).unwrap()));
    }
    assert_eq!(modules[0], ["env.__wrap___imported_wasi_snapshot_preview1_fd_write"]);
    assert_eq!(modules[1], modules[0]);
}

#[test]
fn wrapped_import_uses_wrapper_attributes_and_preserves_real_alias() {
    let Some(dir) = setup() else {
        return;
    };
    let caller = compile(
        dir.path(),
        "caller",
        "int foo(int) __attribute__((import_module(\"wasi_snapshot_preview1\"), import_name(\"host_foo\")));\n\
         int entry(int value) { return foo(value); }\n",
        &["-O2"],
    );
    for (case, source, expected) in [
        (
            "host",
            "int __wrap_foo(int) __attribute__((import_module(\"host\"), import_name(\"wrapper\")));\n\
             int keep(int value) { return __wrap_foo(value); }\n",
            "host.wrapper",
        ),
        (
            "real",
            "extern int __real_foo(int);\n\
             int __wrap_foo(int value) { return __real_foo(value) + 1; }\n",
            "wasi_snapshot_preview1.host_foo",
        ),
    ] {
        let wrapper = compile(dir.path(), case, source, &["-O2"]);
        for (mode, args) in [
            ("final", &["--no-entry", "--export=entry", "--allow-undefined", "--wrap=foo"][..]),
            ("partial", &["-r", "--wrap=foo"][..]),
        ] {
            let mut imports = Vec::new();
            for reference in [true, false] {
                let arm = if reference { "reference" } else { "bald" };
                let out = dir.path().join(format!("{case}-{mode}-{arm}.wasm"));
                let result = link(reference, args, &[caller.clone(), wrapper.clone()], &out);
                assert!(result.status.success(), "{case}/{mode}/{arm}: {}", String::from_utf8_lossy(&result.stderr));
                imports.push(function_imports(&std::fs::read(out).unwrap()));
            }
            let expected = if case == "host" && mode == "partial" {
                vec!["wasi_snapshot_preview1.host_foo", expected]
            } else {
                vec![expected]
            };
            assert_eq!(imports[0], expected, "reference {case}/{mode}");
            assert_eq!(imports[1], imports[0], "{case}/{mode}");
        }
    }
}

#[test]
fn wrapped_import_rejects_conflicting_original_declarations() {
    let Some(dir) = setup() else {
        return;
    };
    let inputs: Vec<_> = ["host_a", "host_b"]
        .into_iter()
        .map(|module| {
            compile(
                dir.path(),
                module,
                &format!(
                    "int foo(int) __attribute__((import_module(\"{module}\"), import_name(\"foo\")));\n\
                     int call_{module}(int value) {{ return foo(value); }}\n"
                ),
                &["-O2"],
            )
        })
        .collect();
    for reference in [true, false] {
        let out = dir.path().join(if reference { "reference.wasm" } else { "bald.wasm" });
        let result = link(reference, &["--no-entry", "--export-all", "--allow-undefined", "--wrap=foo"], &inputs, &out);
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success(), "conflicting original import modules must be rejected");
        assert!(diagnostic.contains("import module mismatch for symbol: foo"), "{diagnostic}");
        assert!(diagnostic.contains("host_a") && diagnostic.contains("host_b"), "{diagnostic}");
    }
}

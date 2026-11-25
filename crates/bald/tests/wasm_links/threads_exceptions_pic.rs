#![cfg(target_os = "linux")]
use crate::support::{compile, link, wasm_setup};
use bald_test_support_wasm_reader::{leb, name};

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

/// wasm-ld `--wrap=X` replaces every reference to `X` with the symbol
/// `__wrap_X`. That symbol is a fresh undefined function: the
/// `import_module`/`import_name` attributes of the original `X` references are
/// not carried over, so when nothing defines `__wrap_X` and undefined symbols
/// are allowed (the embedder supplies the wrapper), wasm-ld 23 links and imports
/// it as `env.__wrap_X`.
#[test]
fn wrapped_explicit_import_reaches_host_wrapper() {
    let Some(dir) = wasm_setup() else {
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
    let Some(dir) = wasm_setup() else {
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
    let Some(dir) = wasm_setup() else {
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

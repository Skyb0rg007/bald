//! Check optimization and symbol retention together, using actual machine code.
use bald_test_support::pe::read_at_rva;
use std::{
    path::{Path, PathBuf},
    process::Command,
};
fn run(c: &mut Command) -> String {
    let out = c.output().unwrap();
    assert!(
        out.status.success(),
        "{c:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
fn exported(path: &Path, name: &str, bin: &Path) -> u64 {
    let text = run(Command::new(bin.join("llvm-readobj"))
        .arg("--coff-exports")
        .arg(path));
    let block = text
        .split("Export {")
        .find(|b| b.lines().any(|l| l.trim() == format!("Name: {name}")))
        .unwrap();
    u64::from_str_radix(
        block
            .lines()
            .find_map(|l| l.trim().strip_prefix("RVA: 0x"))
            .unwrap(),
        16,
    )
    .unwrap()
}
#[test]
fn selected_definitions_optimize_without_losing_native_roots() {
    let Some(helper) = std::env::var_os("BALD_TEST_LTO_WORKER") else {
        return;
    };
    let bin = PathBuf::from(run(Command::new("llvm-config").arg("--bindir")).trim());
    let lib = PathBuf::from(run(Command::new("llvm-config").arg("--libdir")).trim()).join(
        if cfg!(target_os = "macos") {
            "libLTO.dylib"
        } else {
            "libLTO.so"
        },
    );
    let lib = if cfg!(windows) {
        bin.join("LTO.dll")
    } else {
        lib
    };
    let tmp = tempfile::tempdir().unwrap();
    let path = |s: &str| tmp.path().join(s);
    let compile = |name: &str, source: &str, mode: &str| {
        let src = path(name);
        std::fs::write(&src, source).unwrap();
        let obj = src.with_extension("bc");
        run(Command::new(bin.join("clang"))
            .args(["--target=x86_64-pc-windows-msvc", "-O2", "-c", mode])
            .arg(src)
            .arg("-o")
            .arg(&obj));
        obj
    };
    let link = |inputs: &[PathBuf], flags: &[&str]| {
        let out = path("result.dll");
        run(Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-shared", "/nodefaultlib", "--lto-library"])
            .arg(&lib)
            .arg("--lto-worker")
            .arg(&helper)
            .args(inputs)
            .args(flags)
            .arg("-o")
            .arg(&out));
        out
    };
    let constant = |out: &Path, name: &str, value: u8| {
        assert_eq!(
            read_at_rva(out, exported(out, name, &bin), 6),
            [0xb8, value, 0, 0, 0, 0xc3]
        );
    };
    for mode in ["-flto=full", "-flto=thin"] {
        // An ordinary ODR group must retain full cross-module optimization.
        let a = compile(
            "first.ll",
            "target triple = \"x86_64-pc-windows-msvc\"\n$group = comdat any\ndefine weak_odr i32 @group() comdat { ret i32 41 }\n",
            mode,
        );
        let b = compile(
            "second.ll",
            "target triple = \"x86_64-pc-windows-msvc\"\n$group = comdat any\ndefine weak_odr i32 @group() comdat { ret i32 41 }\ndefine i32 @answer() { %v = call i32 @group()\n%r = add i32 %v, 1\nret i32 %r }\n",
            mode,
        );
        let out = link(&[a, b], &["/export:answer"]);
        constant(&out, "answer", 42);
    }
    // Non-ODR groups may have different bodies. The first group still wins,
    // including calls originating in a module whose group was discarded.
    for mode in ["-flto=full", "-flto=thin"] {
        let a = compile(
            "first.ll",
            "target triple = \"x86_64-pc-windows-msvc\"\n$group = comdat any\ndefine weak i32 @group() comdat { ret i32 41 }\n",
            mode,
        );
        let b = compile(
            "second.ll",
            "target triple = \"x86_64-pc-windows-msvc\"\n$group = comdat any\ndefine weak i32 @group() comdat { ret i32 99 }\ndefine i32 @answer() { %v = call i32 @group()\nret i32 %v }\n",
            mode,
        );
        let out = link(&[a, b], &["/export:answer", "/export:group"]);
        constant(&out, "group", 41);
        let asm = run(Command::new(bin.join("llvm-objdump")).arg("-d").arg(&out));
        assert!(!asm.contains("$0x63"), "{asm}");
    }
    let source = compile(
        "specialize.c",
        "__attribute__((noinline)) int secret(int x){return x*x;} int answer(void){return secret(7);}",
        "-flto=full",
    );
    let out = link(std::slice::from_ref(&source), &["/export:public=answer"]);
    constant(&out, "public", 49);
    for flags in [
        vec!["/export:answer", "/export:secret"],
        vec!["--export-all-symbols"],
    ] {
        let out = link(std::slice::from_ref(&source), &flags);
        // Keeping a public parameterized secret must not specialize it to 49.
        let rva = exported(&out, "secret", &bin);
        let code = read_at_rva(&out, rva, 6);
        assert_ne!(code, [0xb8, 49, 0, 0, 0, 0xc3]);
        let asm = run(Command::new(bin.join("llvm-objdump")).arg("-d").arg(&out));
        assert!(asm.contains("imul"), "{asm}");
    }
    let caller = compile(
        "native.c",
        "int secret(int); int native(int x){return secret(x);}",
        "-fno-lto",
    );
    let out = link(&[source, caller], &["/export:native"]);
    let asm = run(Command::new(bin.join("llvm-objdump")).arg("-d").arg(&out));
    assert!(asm.contains("imul"), "{asm}");
    exported(&out, "native", &bin);
    // Metadata directives are roots before any native object has been emitted.
    let directive = compile(
        "directive.c",
        "__declspec(dllexport) int answer(void){return 42;}",
        "-flto=full",
    );
    let out = link(&[directive], &[]);
    constant(&out, "answer", 42);
}

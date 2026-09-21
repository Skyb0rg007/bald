use super::*;

#[test]
fn clang_raw_bitcode_lto_links_and_inlines() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // clang -flto emits *raw* LLVM bitcode (BC\xc0\xde), not an ELF-wrapped
    // slim object like gcc. bald must defer such inputs to the LTO plugin
    // (LLVMgold) rather than rejecting them as unlinkable bitcode, drive
    // cross-module optimization, and link a working, inlined executable.
    if !clang_llvmgold_available() {
        eprintln!("skipping: clang + LLVMgold.so not available");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let mk = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args(["-O2", "-flto", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Confirm the object really is raw bitcode, not ELF.
        let bytes = std::fs::read(&o).unwrap();
        assert_eq!(&bytes[..4], b"BC\xc0\xde", "expected raw LLVM bitcode");
        o
    };
    let a = mk(
        "ca.c",
        "extern int helper(int);\nint compute(int x){ return helper(x) * 2; }\n",
    );
    let b = mk("cb.c", "int helper(int x){ return x + 1; }\n");
    let m = mk(
        "cm.c",
        "#include <stdio.h>\nextern int compute(int);\nint main(void){ printf(\"clto=%d\\n\", compute(20)); return compute(20) - 42; }\n",
    );

    let exe = t.path("clto.out");
    let out = Command::new("clang")
        .arg(format!("-B{}", bdir.display()))
        .arg(format!("-fuse-ld={}", bdir.join("ld").display()))
        .args(["-O2", "-flto", "-o"])
        .arg(&exe)
        .args([&m, &a, &b])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "clang raw-bitcode LTO link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "clto=42\n");
    assert_eq!(res.status.code(), Some(0));

    // compute()/helper() should have been cross-module inlined into main: even
    // though the externally-visible symbols may survive, no call instruction to
    // them remains (only libc calls like printf).
    let dis = Command::new("objdump")
        .args(["-d", "--no-show-raw-insn"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&dis.stdout);
    let calls_inlinee = text
        .lines()
        .any(|l| l.contains("call") && (l.contains("<compute>") || l.contains("<helper>")));
    assert!(
        !calls_inlinee,
        "LTO should have inlined compute/helper away (no call survives)"
    );
}

#[test]
fn clang_lto_claims_zero_symbol_bitcode() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !clang_llvmgold_available() {
        eprintln!("skipping: clang + LLVMgold.so not available");
        return;
    }

    // LLVMgold claims an empty translation unit but may not call add_symbols
    // for it.  The claim_file result remains authoritative: the plugin reads
    // the module again during all_symbols_read.  Bald used to treat the
    // missing callback as an unclaimed file and close that backing fd, making
    // real ThinLTO and full-LTO links fail with "Failed to get file
    // information" / "LLVM bitcode ... but no plugin claimed it".
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let empty_src = t.path("empty.c");
    let main_src = t.path("main.c");
    std::fs::write(&empty_src, "").unwrap();
    std::fs::write(&main_src, "int main(void) { return 0; }\n").unwrap();

    for mode in ["thin", "full"] {
        let flag = format!("-flto={mode}");
        let empty_obj = t.path(&format!("empty-{mode}.o"));
        let main_obj = t.path(&format!("main-{mode}.o"));
        for (src, obj) in [(&empty_src, &empty_obj), (&main_src, &main_obj)] {
            let out = Command::new("clang")
                .args(["-O2", &flag, "-c"])
                .arg(src)
                .arg("-o")
                .arg(obj)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "clang {mode}-LTO compile failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let bytes = std::fs::read(obj).unwrap();
            assert_eq!(&bytes[..4], b"BC\xc0\xde", "expected raw LLVM bitcode");
        }
        let archive = t.path(&format!("libempty-{mode}.a"));
        let out = Command::new("ar")
            .arg("crs")
            .arg(&archive)
            .arg(&empty_obj)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "archive {mode}-LTO empty module failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let exe = t.path(&format!("empty-{mode}.out"));
        let out = Command::new("clang")
            .arg(format!("-B{}", bdir.display()))
            .arg(format!("-fuse-ld={}", bdir.join("ld").display()))
            .args(["-O2", &flag, "-o"])
            .arg(&exe)
            .args([&empty_obj, &main_obj])
            // Exercise the same zero-symbol module as an explicitly selected
            // archive member as well as a direct object.
            .arg("-Wl,--whole-archive")
            .arg(&archive)
            .arg("-Wl,--no-whole-archive")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang {mode}-LTO zero-symbol link failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(run(&exe).status.code(), Some(0));
    }
}

#[test]
fn hidden_and_localized_lto_definitions_can_specialize() {
    if !elf_x86_64_host() || !clang_llvmgold_available() {
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let command = |args: &[&str], inputs: &[&Path], output: &Path| {
        let mut c = Command::new("clang");
        c.args(args).args(inputs).arg("-o").arg(output);
        let result = c.output().unwrap();
        assert!(
            result.status.success(),
            "{c:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    let source = t.path("private.c");
    let object = t.path("private.o");
    let native_source = t.path("native.c");
    let native = t.path("native.o");
    std::fs::write(
        &native_source,
        "int secret(int); int native_answer(void){return secret(8);}",
    )
    .unwrap();
    command(&["-O2", "-fPIC", "-c"], &[&native_source], &native);
    let script = t.path("exports.map");
    std::fs::write(&script, "{ global: answer; native_answer; local: *; };").unwrap();
    for hidden in [true, false] {
        std::fs::write(&source, format!(
            "__attribute__((noinline{})) int secret(int x){{return x*x;}} int answer(void){{return secret(7);}}",
            if hidden { ",visibility(\"hidden\")" } else { "" }
        )).unwrap();
        command(&["-O2", "-flto", "-fPIC", "-c"], &[&source], &object);
        let linker = format!("-fuse-ld={}", bdir.join("ld").display());
        let version = format!("-Wl,--version-script={}", script.display());
        for native_root in [false, true] {
            let library = t.path("private.so");
            let mut flags = vec![
                "-O2",
                "-flto",
                "-shared",
                "-nostdlib",
                &linker,
                "-Wl,--no-fork",
            ];
            if !hidden {
                flags.push(&version);
            }
            let mut inputs = vec![object.as_path()];
            if native_root {
                inputs.push(&native);
            }
            command(&flags, &inputs, &library);
            let asm = Command::new("objdump")
                .arg("-d")
                .arg(&library)
                .output()
                .unwrap();
            assert!(asm.status.success());
            let asm = String::from_utf8(asm.stdout).unwrap();
            if native_root {
                assert!(asm.contains("imul"), "{asm}");
            } else {
                assert!(!asm.contains("imul") && asm.contains("$0x31"), "{asm}");
            }
            let caller = t.path("check.c");
            std::fs::write(&caller, if native_root {
                "int answer(void),native_answer(void); int main(void){return answer()!=49 || native_answer()!=64;}"
            } else { "int answer(void); int main(void){return answer()!=49;}" }).unwrap();
            let executable = t.path("check");
            command(&[], &[&caller, &library], &executable);
            assert_eq!(run(&executable).status.code(), Some(0));
        }
        if hidden {
            let partial = t.path("partial.o");
            command(
                &["-O2", "-flto", "-nostdlib", "-r", &linker, "-Wl,--no-fork"],
                &[&object],
                &partial,
            );
            let symbols = Command::new("nm").arg(&partial).output().unwrap();
            assert!(symbols.status.success());
            assert!(String::from_utf8_lossy(&symbols.stdout).contains(" secret"));
        }
    }
}

#[test]
fn mllvm_options_reach_the_elf_lto_backend() {
    if !elf_x86_64_host() || !clang_llvmgold_available() {
        eprintln!("skipping: x86-64 Linux clang + LLVMgold.so not available");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let source = t.path("backend.c");
    std::fs::write(&source, "int main(void) { return 0; }\n").unwrap();
    for mode in ["-flto=full", "-flto=thin"] {
        let exe = t.path("backend.out");
        let link = |option: &str| {
            Command::new("clang")
                .arg(format!("-fuse-ld={}", bdir.join("ld").display()))
                .args([mode, "-Wl,--no-fork,--lto-O0,-mllvm"])
                .arg(format!("-Wl,{option}"))
                .arg(&source)
                .arg("-o")
                .arg(&exe)
                .output()
                .unwrap()
        };
        let result = link("-enable-machine-outliner=never");
        assert!(
            result.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(run(&exe).status.code(), Some(0));
        let result = link("-bald-test-unknown-backend-option");
        assert!(!result.status.success());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("bald-test-unknown-backend-option"),
            "{stderr}"
        );
        assert!(stderr.contains("Unknown command line argument"), "{stderr}");
    }
}

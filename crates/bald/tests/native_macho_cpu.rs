//! CPU defaults reach both libLTO C API generators without a C++ helper.
use bald_llvm_lto::{Session, native::NativeInput};
use bald_llvm_lto_types::CompileOptions;
use bald_test_support_lto::{llvm_config_program, llvm_toolchain};
use std::{fs, process::Command};

fn run(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn cpu_defaults_change_full_and_thin_capi_codegen() {
    if llvm_config_program().is_none() {
        assert!(std::env::var_os("BALD_REQUIRE_NATIVE_LTO").is_none());
        eprintln!("skipping: native libLTO CPU test needs an LLVM SDK");
        return;
    }
    let (bin, library) = llvm_toolchain();
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("vector.ll");
    fs::write(&source, r#"
        target datalayout = "e-m:o-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
        target triple = "x86_64-apple-macosx13.0.0"
        define <8 x i32> @add8(<8 x i32> %a, <8 x i32> %b) {
            %c = add <8 x i32> %a, %b
            ret <8 x i32> %c
        }
    "#).unwrap();
    let full = directory.path().join("full.bc");
    let thin = directory.path().join("thin.bc");
    run(Command::new(bin.join("llvm-as"))
        .arg(&source)
        .arg("-o")
        .arg(&full));
    run(Command::new(bin.join("opt"))
        .arg("-module-summary")
        .arg(&full)
        .arg("-o")
        .arg(&thin));
    let options = ["-mcpu=haswell".to_owned()];
    let session = Session::open_with_options(&library, &options).unwrap();
    for input in [&full, &thin] {
        let bytes = fs::read(input).unwrap();
        let module = NativeInput::new(&bytes);
        let generated = session
            .native_link(
                &[&module],
                CompileOptions {
                    threads: 1,
                    cache_dir: None,
                    backend: &options,
                    tuning: None,
                },
            )
            .compile_liblto(&[b"_add8"])
            .unwrap();
        assert_eq!(generated.len(), 1);
        let object = directory.path().join("native.o");
        fs::write(&object, &generated[0]).unwrap();
        let code = run(Command::new(bin.join("llvm-objdump"))
            .arg("--disassemble")
            .arg(&object));
        assert!(code.contains("vpaddd"), "{input:?}: {code}");
    }
}

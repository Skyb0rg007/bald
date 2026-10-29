use bald_llvm_lto_capi::compile;
use bald_llvm_lto_core::{Lib, Module};
use bald_llvm_lto_types::CompileOptions;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bitcode(directory: &Path, tools: &Path, name: &str, body: &str, thin: bool) -> Vec<u8> {
    let source = directory.join(format!("{name}.ll"));
    let object = directory.join(format!("{name}.bc"));
    std::fs::write(
        &source,
        format!("target datalayout = \"e-m:o-i64:64-f80:128-n8:16:32:64-S128\"\ntarget triple = \"x86_64-apple-macosx13.0.0\"\n{body}\n"),
    )
    .unwrap();
    let mut command = Command::new(tools.join(if thin { "opt" } else { "llvm-as" }));
    if thin {
        command.arg("-module-summary");
    }
    let output = command
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(object).unwrap()
}

fn options() -> CompileOptions<'static> {
    CompileOptions {
        threads: 1,
        cache_dir: None,
        backend: &[],
        tuning: None,
    }
}

fn sdk() -> Option<(Lib, PathBuf)> {
    let config = std::env::var_os("LLVM_CONFIG").unwrap_or_else(|| "llvm-config".into());
    let output = Command::new(config)
        .args(["--libdir", "--bindir"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let paths = String::from_utf8(output.stdout).ok()?;
    let mut paths = paths.lines();
    let library = Path::new(paths.next()?).join(if cfg!(target_os = "macos") {
        "libLTO.dylib"
    } else if cfg!(windows) {
        "LTO.dll"
    } else {
        "libLTO.so"
    });
    let tools = PathBuf::from(paths.next()?);
    if !library.exists() {
        return None;
    }
    Some((
        Lib::open(&library).expect("test SDK can open libLTO (enable bald-lto-built/lto)"),
        tools,
    ))
}

#[test]
fn capi_rejects_duplicate_strong_thin_definitions_and_keeps_weak_control() {
    let directory = tempfile::tempdir().unwrap();
    let Some((lib, tools)) = sdk() else {
        eprintln!("skip: LLVM SDK unavailable");
        return;
    };
    let a = bitcode(
        directory.path(),
        &tools,
        "a",
        "define i32 @foo() { ret i32 1 }",
        true,
    );
    let b = bitcode(
        directory.path(),
        &tools,
        "b",
        "define i32 @foo() { ret i32 2 }",
        true,
    );
    let error = compile(&lib, &[&a, &b], &[b"_foo"], options(), None).unwrap_err();
    assert!(
        error.to_string().contains("duplicate LLVM symbol: _foo"),
        "{error:#}"
    );
    let weak = bitcode(
        directory.path(),
        &tools,
        "weak",
        "define weak i32 @foo() { ret i32 3 }",
        true,
    );
    assert!(
        !compile(&lib, &[&a, &weak], &[b"_foo"], options(), None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn capi_treats_codegen_error_diagnostic_as_failure() {
    let directory = tempfile::tempdir().unwrap();
    let Some((lib, tools)) = sdk() else {
        eprintln!("skip: LLVM SDK unavailable");
        return;
    };
    let bad = bitcode(
        directory.path(),
        &tools,
        "bad",
        "module asm \"invalid\"\ndefine i32 @main() { ret i32 0 }",
        false,
    );
    let error = compile(&lib, &[&bad], &[b"_main"], options(), None).unwrap_err();
    assert!(error.to_string().contains("invalid"), "{error:#}");
}

#[test]
fn thin_codegen_error_cannot_succeed() {
    const CHILD: &str = "BALD_TEST_THIN_ERROR_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let Some((lib, tools)) = sdk() else {
            std::process::exit(77);
        };
        let directory = tempfile::tempdir().unwrap();
        let bad = bitcode(
            directory.path(),
            &tools,
            "bad-thin",
            "module asm \"invalid\"\ndefine i32 @main() { ret i32 0 }",
            true,
        );
        let result = compile(&lib, &[&bad], &[b"_main"], options(), None);
        if let Err(error) = result {
            eprintln!("{error:#}");
            std::process::exit(42);
        }
        std::process::exit(0);
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "thin_codegen_error_cannot_succeed",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    if output.status.code() == Some(77) {
        return;
    }
    assert!(
        !output.status.success(),
        "ThinLTO silently accepted invalid module asm"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("invalid"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn eager_metadata_retains_autolink_options_in_a_disposable_context() {
    let directory = tempfile::tempdir().unwrap();
    let Some((lib, tools)) = sdk() else { return };
    for thin in [false, true] {
        for options in [false, true] {
            let body = if options {
                "define i32 @foo() { ret i32 1 }\n!llvm.linker.options = !{!0}\n!0 = !{!\"-framework\", !\"Example\", !\"-lprovider\"}"
            } else {
                "define i32 @foo() { ret i32 1 }"
            };
            let bytes = bitcode(directory.path(), &tools, "options", body, thin);
            for _ in 0..3 {
                let module = Module::parse_metadata_eager(&lib, &bytes).unwrap();
                let linker_options = module.linker_options();
                let metadata = module.metadata();
                assert_eq!(linker_options, metadata.linker_options);
                assert_eq!(
                    linker_options,
                    if options {
                        b" -framework Example -lprovider".as_slice()
                    } else {
                        b"".as_slice()
                    }
                );
                assert!(metadata.symbols.iter().any(|(name, _)| name == b"_foo"));
            }
            assert!(
                !Module::parse_metadata(&lib, &bytes)
                    .unwrap()
                    .metadata()
                    .symbols
                    .is_empty()
            );
        }
    }
}

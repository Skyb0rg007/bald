//! Check what libLTO's C API can replace without the C++ resolution helper.
use bald_llvm_lto::{Session, native::NativeInput};
use bald_llvm_lto_types::CompileOptions;
use bald_test_support_lto::{helper::native_helper, llvm_config_program, llvm_toolchain};
use bald_test_support_pe::pe::read_at_rva;
use std::{path::Path, process::Command};

fn success(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn exported_code(image: &Path, name: &str, bin: &Path, size: usize) -> Vec<u8> {
    let text = success(
        Command::new(bin.join("llvm-readobj"))
            .arg("--coff-exports")
            .arg(image),
    );
    let block = text
        .split("Export {")
        .find(|block| {
            block
                .lines()
                .any(|line| line.trim() == format!("Name: {name}"))
        })
        .unwrap();
    let rva = block
        .lines()
        .find_map(|line| line.trim().strip_prefix("RVA: 0x"))
        .unwrap();
    read_at_rva(image, u64::from_str_radix(rva, 16).unwrap(), size).to_vec()
}

#[test]
fn capi_optimizes_full_and_thin_lto_but_cannot_express_native_comdat_winners() {
    if llvm_config_program().is_none() {
        assert!(std::env::var_os("BALD_REQUIRE_NATIVE_LTO").is_none());
        eprintln!("skipping: the libLTO C API comparison requires an LLVM SDK");
        return;
    }
    let (bin, library) = llvm_toolchain();
    let bald = Path::new(env!("CARGO_BIN_EXE_bald"));
    // Comparing multiple SDKs must not install an extra helper beside Bald:
    // discovery tests need to exercise building a missing helper themselves.
    let helper_dir = bald.parent().unwrap().join("lto-capi-test-helpers");
    std::fs::create_dir_all(&helper_dir).unwrap();
    let Some(helper) = native_helper(&helper_dir.join(bald.file_name().unwrap())) else {
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name);
    let compile = |name: &str, source: &str, mode: &str| {
        let input = path(&format!("{name}.ll"));
        let object = path(&format!("{name}.o"));
        std::fs::write(
            &input,
            format!("target triple = \"x86_64-pc-windows-msvc\"\n{source}\n"),
        )
        .unwrap();
        success(
            Command::new(bin.join("clang"))
                .args(["--target=x86_64-pc-windows-msvc", "-O2", mode, "-c"])
                .arg(input)
                .arg("-o")
                .arg(&object),
        );
        object
    };
    let link = |objects: &[std::path::PathBuf], output: &Path| {
        let mut command = Command::new(bald);
        command
            .args([
                "--no-fork",
                "/dll",
                "/noentry",
                "/nodefaultlib",
                "/export:answer",
            ])
            .args(objects)
            .arg("-o")
            .arg(output);
        command
    };
    let session = Session::open(&library).unwrap();
    let capi = |objects: &[std::path::PathBuf], preserve: &[&[u8]]| {
        let bytes: Vec<_> = objects.iter().map(|p| std::fs::read(p).unwrap()).collect();
        let inputs: Vec<_> = bytes.iter().map(|b| NativeInput::new(b)).collect();
        let refs: Vec<_> = inputs.iter().collect();
        let generated = session
            .native_link(
                &refs,
                CompileOptions {
                    threads: 2,
                    cache_dir: None,
                    backend: &[],
                    tuning: None,
                },
            )
            .compile_liblto(preserve)
            .unwrap();
        generated
            .iter()
            .enumerate()
            .map(|(i, bytes)| {
                let file = path(&format!("capi-{i}.o"));
                std::fs::write(&file, bytes).unwrap();
                file
            })
            .collect::<Vec<_>>()
    };
    for mode in ["-flto=full", "-flto=thin"] {
        let increment = compile(
            "increment",
            "define i32 @increment(i32 %x) { %r = add i32 %x, 1\nret i32 %r }",
            mode,
        );
        let answer = compile(
            "answer",
            "declare i32 @increment(i32)\ndefine i32 @answer() { %r = call i32 @increment(i32 41)\nret i32 %r }",
            mode,
        );
        // No C++ entry point is used: the C API retains exports and performs
        // cross-module optimization for ordinary full LTO and ThinLTO.
        let generated = capi(&[increment.clone(), answer], &[b"answer"]);
        let image = path("basic.dll");
        success(&mut link(&generated, &image));
        assert_eq!(
            exported_code(&image, "answer", &bin, 6),
            [0xb8, 42, 0, 0, 0, 0xc3],
            "{mode}"
        );

        let group = compile(
            "group",
            "$group = comdat largest\ndeclare i32 @increment(i32)\ndefine i32 @group() comdat { %a = call i32 @increment(i32 41)\n%b = call i32 @increment(i32 %a)\nret i32 %b }",
            mode,
        );
        let answer = compile(
            "answer",
            "declare i32 @group()\ndefine i32 @answer() { %r = call i32 @group()\nret i32 %r }",
            mode,
        );
        let nops = std::iter::repeat_n("nop", 128)
            .collect::<Vec<_>>()
            .join("; ");
        let native = compile(
            "native",
            &format!(
                "$group = comdat largest\ndefine i32 @group() comdat {{ call void asm sideeffect \"{nops}\", \"\"()\nret i32 13 }}"
            ),
            "-fno-lto",
        );
        let ir = [increment, group, answer];
        let mut generated = capi(&ir, &[b"answer", b"group"]);
        generated.insert(0, native.clone());
        let image = path("capi.dll");
        success(link(&generated, &image).arg("/export:group"));
        // libLTO sees only its IR candidate: it folds 43 into answer before
        // the final native link selects the larger group, which returns 13.
        // This is evidence against using this C API as an unconditional PE
        // fallback, rather than an expected behavior for Bald's LTO driver.
        assert_eq!(exported_code(&image, "group", &bin, 1), [0x90], "{mode}");
        assert_eq!(
            exported_code(&image, "answer", &bin, 6),
            [0xb8, 43, 0, 0, 0, 0xc3],
            "{mode}"
        );
        let image = path("helper.dll");
        let mut objects = vec![native];
        objects.extend(ir);
        success(
            link(&objects, &image)
                .arg("--lto-library")
                .arg(&library)
                .arg("--lto-adapter")
                .arg(&helper)
                .arg("/export:group"),
        );
        // The resolution helper removes the rejected IR body before it can
        // be inlined. answer then jumps to the native winner returning 13.
        assert_eq!(exported_code(&image, "answer", &bin, 1), [0xe9], "{mode}");
    }
}

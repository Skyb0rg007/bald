//! Exercise LTO COMDATs through the same emitted-COFF selector as native inputs.
use bald_llvm_lto::{CompileOptions, NativeInput, Session};
use bald_test_support::pe::read_at_rva;
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn success(command: &mut Command) -> Output {
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}
fn exported_word(path: &Path, name: &str, readobj: &Path) -> u32 {
    let text =
        String::from_utf8(success(Command::new(readobj).arg("--coff-exports").arg(path)).stdout)
            .unwrap();
    let block = text
        .split("Export {")
        .find(|s| s.lines().any(|l| l.trim() == format!("Name: {name}")))
        .unwrap();
    let value = block
        .lines()
        .find_map(|l| l.trim().strip_prefix("RVA: 0x"))
        .unwrap();
    let rva = u64::from_str_radix(value, 16).unwrap();
    u32::from_le_bytes(read_at_rva(path, rva, 4).try_into().unwrap())
}
fn source(kind: &str, words: usize, value: u32, tag: u32) -> String {
    let contents = std::iter::repeat_n(format!("i32 {value}"), words)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "target triple = \"x86_64-pc-windows-msvc\"\n$group = comdat {kind}\n@group = global [{words} x i32] [{contents}], comdat\n@tag = global i32 {tag}, comdat($group)\n"
    )
}
fn link(binary: &Path, objects: &[PathBuf], output: &Path, bald: bool) -> Command {
    let mut cmd = Command::new(binary);
    if bald {
        cmd.args(["--no-fork", "-shared", "-o"]).arg(output);
    } else {
        cmd.args(["/dll", "/noentry"])
            .arg(format!("/out:{}", output.display()));
    }
    cmd.args(["/nodefaultlib", "/export:group", "/export:tag"]);
    cmd.args(objects);
    cmd
}

#[test]
fn native_lto_comdat_rules_match_emitted_coff() {
    let Some(helper) = std::env::var_os("BALD_TEST_LTO_WORKER").map(PathBuf::from) else {
        eprintln!("set BALD_TEST_LTO_WORKER to the LLVM shared helper");
        return;
    };
    let config = |arg| {
        String::from_utf8(success(Command::new("llvm-config").arg(arg)).stdout)
            .unwrap()
            .trim()
            .to_owned()
    };
    let bin = PathBuf::from(config("--bindir"));
    let lib = PathBuf::from(config("--libdir")).join(if cfg!(target_os = "macos") {
        "libLTO.dylib"
    } else {
        "libLTO.so"
    });
    let lib = if cfg!(windows) {
        bin.join("LTO.dll")
    } else {
        lib
    };
    let clang = bin.join("clang");
    let readobj = bin.join("llvm-readobj");
    let lld = bin.join("lld-link");
    let bald = Path::new(env!("CARGO_BIN_EXE_bald"));
    let root = tempfile::tempdir().unwrap();
    let session = Session::open(&lib).unwrap();
    let installed = root.path().join(bald.file_name().unwrap());
    std::fs::copy(bald, &installed).unwrap();
    let helper_name = if cfg!(windows) {
        "bald-lto.dll"
    } else if cfg!(target_os = "macos") {
        "libbald-lto.dylib"
    } else {
        "libbald-lto.so"
    };
    std::fs::copy(&helper, root.path().join(helper_name)).unwrap();
    // (left kind/size/value, right kind/size/value, expected winner).
    let cases = [
        ("any", 1, 7, "any", 2, 11, Some(0)),
        ("samesize", 1, 7, "samesize", 1, 11, Some(0)),
        ("samesize", 1, 7, "samesize", 2, 11, None),
        ("exactmatch", 1, 7, "exactmatch", 1, 7, Some(0)),
        ("exactmatch", 1, 7, "exactmatch", 1, 11, None),
        ("exactmatch", 1, 7, "exactmatch", 2, 7, None),
        ("largest", 1, 7, "largest", 2, 11, Some(1)),
        ("largest", 2, 7, "largest", 1, 11, Some(0)),
        ("largest", 1, 7, "largest", 1, 11, Some(0)),
        ("any", 1, 7, "largest", 2, 11, Some(1)),
        ("largest", 1, 7, "any", 2, 11, Some(1)),
        ("samesize", 1, 7, "any", 1, 11, None),
        ("exactmatch", 1, 7, "largest", 1, 7, None),
        ("nodeduplicate", 1, 7, "nodeduplicate", 1, 7, None),
    ];
    let mut checked = 0;
    for (case, &(left, nl, vl, right, nr, vr, winner)) in cases.iter().enumerate() {
        for modes in [
            ["full", "full"],
            ["thin", "thin"],
            ["full", "thin"],
            ["thin", "full"],
        ] {
            let mut bitcode = Vec::new();
            let mut native = Vec::new();
            for (i, (kind, n, value, tag)) in [(left, nl, vl, 101), (right, nr, vr, 202)]
                .into_iter()
                .enumerate()
            {
                let source_file = root.path().join(format!("{case}-{i}.ll"));
                std::fs::write(&source_file, source(kind, n, value, tag)).unwrap();
                let object = source_file.with_extension("bc");
                success(
                    Command::new(&clang)
                        .args(["--target=x86_64-pc-windows-msvc", "-c", "-O2"])
                        .arg(format!("-flto={}", modes[i]))
                        .arg(&source_file)
                        .arg("-o")
                        .arg(&object),
                );
                bitcode.push(object);
                let object = source_file.with_extension("obj");
                success(
                    Command::new(&clang)
                        .args(["--target=x86_64-pc-windows-msvc", "-c", "-O2"])
                        .arg(&source_file)
                        .arg("-o")
                        .arg(&object),
                );
                native.push(object);
            }
            let data: Vec<_> = bitcode.iter().map(|p| std::fs::read(p).unwrap()).collect();
            let inputs: Vec<_> = data.iter().map(|b| NativeInput::new(b)).collect();
            let refs: Vec<_> = inputs.iter().collect();
            let options = CompileOptions {
                threads: 2,
                cache_dir: None,
                backend: &[],
            };
            let objects = session
                .native_link(&refs, options)
                .compile_worker(&helper, &[], false)
                .unwrap();
            let generated: Vec<_> = objects
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    let p = root.path().join(format!("generated-{i}.obj"));
                    std::fs::write(&p, b).unwrap();
                    p
                })
                .collect();
            // Native LLD is the reference for actual section sizes/contents;
            // LLD's bitcode reader itself does not implement every selection.
            let reference = root.path().join("reference.dll");
            let expected = link(&lld, &native, &reference, false).output().unwrap();
            // LLD 18 diagnoses duplicate associative globals when LARGEST
            // replaces an earlier leader. Check Bald against the group rule
            // directly in that case; do not treat this reference bug as policy.
            let reference_largest_bug = winner == Some(1)
                && String::from_utf8_lossy(&expected.stderr).contains("duplicate symbol: tag");
            assert_eq!(
                expected.status.success() || reference_largest_bug,
                winner.is_some(),
                "native reference {case} {modes:?}: {expected:?}"
            );
            for (label, objects) in [("generated", &generated), ("bitcode", &bitcode)] {
                let output = root.path().join(format!("{label}.dll"));
                std::fs::write(&output, b"previous output").unwrap();
                let result = link(bald, objects, &output, true)
                    .arg(format!("--lto-library={}", lib.display()))
                    .arg(format!("--lto-worker={}", helper.display()))
                    .output()
                    .unwrap();
                assert_eq!(
                    result.status.success(),
                    winner.is_some(),
                    "case {case} {modes:?} {label}: {result:?}"
                );
                if let Some(winner) = winner {
                    assert_eq!(exported_word(&output, "group", &readobj), [vl, vr][winner]);
                    assert_eq!(exported_word(&output, "tag", &readobj), [101, 202][winner]);
                    if expected.status.success() {
                        assert_eq!(
                            exported_word(&output, "tag", &readobj),
                            exported_word(&reference, "tag", &readobj)
                        );
                    }
                } else {
                    assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
                }
            }
            if case == 1 && modes[0] == modes[1] {
                let output = root.path().join("auto.dll");
                success(
                    link(&installed, &bitcode, &output, true)
                        .env_remove("BALD_LTO_WORKER")
                        .arg(format!("--lto-library={}", lib.display())),
                );
                assert_eq!(exported_word(&output, "tag", &readobj), 101);
            }
            checked += 1;
        }
    }
    // Native LARGEST must prevent premature ANY selection between IR inputs.
    // Function leaders must use generated section sizes, too.
    for function in [false, true] {
        let mut inputs = Vec::new();
        for (i, words) in [1, 2, 3].into_iter().enumerate() {
            let kind = if i == 0 || function { "largest" } else { "any" };
            let ir = if function {
                let nops = std::iter::repeat_n("nop", words * 16)
                    .collect::<Vec<_>>()
                    .join("; ");
                format!(
                    "target triple = \"x86_64-pc-windows-msvc\"\n$group = comdat {kind}\ndefine i32 @group() comdat {{\ncall void asm sideeffect \"{nops}\", \"\"()\nret i32 7\n}}\n@tag = global i32 {words}, comdat($group)\n"
                )
            } else {
                source(kind, words, words as u32, words as u32)
            };
            let file = root.path().join(format!("extra-{i}.ll"));
            let object = file.with_extension(if i == 0 { "obj" } else { "bc" });
            std::fs::write(&file, ir).unwrap();
            let mut cmd = Command::new(&clang);
            cmd.args(["--target=x86_64-pc-windows-msvc", "-c", "-O2"]);
            if i != 0 {
                cmd.arg(if i == 1 { "-flto=full" } else { "-flto=thin" });
            }
            success(cmd.arg(&file).arg("-o").arg(&object));
            inputs.push(object);
        }
        let output = root.path().join("mixed-native.dll");
        success(
            link(bald, &inputs, &output, true)
                .arg(format!("--lto-library={}", lib.display()))
                .arg(format!("--lto-worker={}", helper.display())),
        );
        assert_eq!(exported_word(&output, "tag", &readobj), 3);
        if !function {
            assert_eq!(exported_word(&output, "group", &readobj), 3);
        }
        checked += 1;
    }
    eprintln!("{checked} COMDAT cases passed through full/Thin/mixed LTO and native COFF");
}

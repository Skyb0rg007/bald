//! Exercise LTO COMDATs through the same emitted-COFF selector as native inputs.
use bald_llvm_lto::Session;
use bald_llvm_lto::native::NativeInput;
use bald_llvm_lto_types::CompileOptions;
use bald_test_support_pe::pe::read_at_rva;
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
fn exported_bytes(path: &Path, name: &str, readobj: &Path, size: usize) -> Vec<u8> {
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
    read_at_rva(path, rva, size).to_vec()
}
fn exported_word(path: &Path, name: &str, readobj: &Path) -> u32 {
    u32::from_le_bytes(exported_bytes(path, name, readobj, 4).try_into().unwrap())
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
    let helper = bald_test_support_base::lto::native_helper(Path::new(env!("CARGO_BIN_EXE_bald")));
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
    // Homebrew installs LLD in its own prefix, beside no llvm-config.
    let lld = Some(bin.join("lld-link"))
        .filter(|path| path.exists())
        .unwrap_or_else(|| PathBuf::from("lld-link"));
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
            let mut selection = bald_pe_driver_lto::comdat::Selection::default();
            let mut select =
                |probes: &[bald_llvm_lto_bridge::Probe<'_>]| selection.select(&[], probes);
            let objects = session.native_link(&refs, options).compile_selected(
                &helper,
                bald_llvm_lto_types::NativeSymbols {
                    visible: &["group".into(), "tag".into()],
                    ..Default::default()
                },
                false,
                &mut select,
            );
            assert_eq!(
                objects.is_ok(),
                winner.is_some(),
                "case {case}: {objects:?}"
            );
            let objects = objects.unwrap_or_default();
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
                if label == "generated" && winner.is_none() {
                    continue;
                }
                let output = root.path().join(format!("{label}.dll"));
                std::fs::write(&output, b"previous output").unwrap();
                let result = link(bald, objects, &output, true)
                    .arg(format!("--lto-library={}", lib.display()))
                    .arg(format!("--lto-adapter={}", helper.display()))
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
                        .env_remove("BALD_LTO_ADAPTER")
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
                .arg(format!("--lto-adapter={}", helper.display())),
        );
        assert_eq!(exported_word(&output, "tag", &readobj), 3);
        if !function {
            assert_eq!(exported_word(&output, "group", &readobj), 3);
        }
        checked += 1;
    }
    for mode in ["full", "thin"] {
        // With special COMDATs present, unrelated cross-module calls must fold.
        let mut inputs = Vec::new();
        for (i, extra) in [
            "define i32 @helper(i32 %x) { %v = add i32 %x, 1\nret i32 %v }",
            "declare i32 @helper(i32)\ndefine i32 @answer() { %v = call i32 @helper(i32 41)\nret i32 %v }",
        ].into_iter().enumerate() {
            let file = root.path().join(format!("inline-{i}.ll"));
            std::fs::write(&file, format!("{}{extra}\n", source("largest", i + 1, i as u32, i as u32))).unwrap();
            let object = file.with_extension("bc");
            success(Command::new(&clang).args(["--target=x86_64-pc-windows-msvc", "-O2", "-c"])
                .arg(format!("-flto={mode}")).arg(&file).arg("-o").arg(&object));
            inputs.push(object);
        }
        let output = root.path().join("inline.dll");
        success(
            link(bald, &inputs, &output, true)
                .arg("/export:answer")
                .arg(format!("--lto-library={}", lib.display()))
                .arg(format!("--lto-adapter={}", helper.display())),
        );
        assert_eq!(
            exported_bytes(&output, "answer", &readobj, 6),
            [0xb8, 42, 0, 0, 0, 0xc3],
            "{mode} cross-module fold"
        );

        // The IR leader is larger before LTO, but shrinks below the native
        // candidate after cross-module inlining. Selection must remain fixed.
        let sources = [
            "target triple = \"x86_64-pc-windows-msvc\"\n$group = comdat largest\ndefine i32 @group() comdat { call void asm sideeffect \"nop; nop; nop; nop\", \"\"()\nret i32 13 }\n@tag = global i32 13, comdat($group)\n",
            "target triple = \"x86_64-pc-windows-msvc\"\n$group = comdat largest\ndeclare i32 @helper(i32)\ndefine i32 @group() comdat { %a = call i32 @helper(i32 41)\n%b = call i32 @helper(i32 %a)\nret i32 %b }\n@tag = global i32 43, comdat($group)\n",
            "target triple = \"x86_64-pc-windows-msvc\"\ndefine i32 @helper(i32 %x) { %v = add i32 %x, 1\nret i32 %v }\ndeclare i32 @group()\ndefine i32 @answer() { %r = call i32 @group()\nret i32 %r }\n",
        ];
        inputs.clear();
        for (i, source) in sources.iter().enumerate() {
            let file = root.path().join(format!("shrink-{i}.ll"));
            std::fs::write(&file, source).unwrap();
            let object = file.with_extension(if i == 0 { "obj" } else { "bc" });
            let mut cmd = Command::new(&clang);
            cmd.args(["--target=x86_64-pc-windows-msvc", "-O2", "-c"]);
            if i != 0 {
                cmd.arg(format!("-flto={mode}"));
            }
            success(cmd.arg(&file).arg("-o").arg(&object));
            inputs.push(object);
        }
        for _ in 0..2 {
            success(
                link(bald, &inputs, &output, true)
                    .arg("/export:answer")
                    .arg(format!("--lto-library={}", lib.display()))
                    .arg(format!("--lto-adapter={}", helper.display()))
                    .arg(format!(
                        "--lto-cache-dir={}",
                        root.path().join(format!("cache-{mode}")).display()
                    )),
            );
            assert_eq!(exported_word(&output, "tag", &readobj), 43);
            assert_eq!(
                exported_bytes(&output, "group", &readobj, 6),
                [0xb8, 43, 0, 0, 0, 0xc3],
                "{mode} optimized leader"
            );
            assert_eq!(
                exported_bytes(&output, "answer", &readobj, 6),
                [0xb8, 43, 0, 0, 0, 0xc3],
                "{mode} selected COMDAT inline"
            );
        }
        // Reverse the size ordering: callers must use the native winner,
        // never an inlined body from the rejected IR group.
        let native = root.path().join("shrink-0.ll");
        let text = sources[0].replace(
            "nop; nop; nop; nop",
            &std::iter::repeat_n("nop", 128)
                .collect::<Vec<_>>()
                .join("; "),
        );
        std::fs::write(&native, text).unwrap();
        success(
            Command::new(&clang)
                .args(["--target=x86_64-pc-windows-msvc", "-O2", "-c"])
                .arg(&native)
                .arg("-o")
                .arg(&inputs[0]),
        );
        success(
            link(bald, &inputs, &output, true)
                .arg("/export:answer")
                .arg(format!("--lto-library={}", lib.display()))
                .arg(format!("--lto-adapter={}", helper.display())),
        );
        assert_eq!(exported_word(&output, "tag", &readobj), 13);
        assert_eq!(
            exported_bytes(&output, "answer", &readobj, 1),
            [0xe9],
            "{mode} call native winner"
        );
        let duplicate = vec![
            inputs[0].clone(),
            inputs[0].clone(),
            inputs[1].clone(),
            inputs[2].clone(),
        ];
        success(
            link(bald, &duplicate, &output, true)
                .arg("/export:answer")
                .arg(format!("--lto-library={}", lib.display()))
                .arg(format!("--lto-adapter={}", helper.display())),
        );
        assert_eq!(
            exported_word(&output, "tag", &readobj),
            13,
            "{mode} repeated native input"
        );

        // A backend-introduced memcpy pulls a native archive member that
        // changes the winner after the first LTO pass. Recompute selection.
        let native_text = std::fs::read_to_string(&native).unwrap();
        std::fs::write(
            &native,
            format!("{native_text}\ndefine ptr @memcpy(ptr %d, ptr %s, i64 %n) {{ ret ptr %d }}\n"),
        )
        .unwrap();
        success(
            Command::new(&clang)
                .args(["--target=x86_64-pc-windows-msvc", "-O2", "-c"])
                .arg(&native)
                .arg("-o")
                .arg(&inputs[0]),
        );
        let archive = root.path().join("late.lib");
        success(
            Command::new(bin.join("llvm-ar"))
                .arg("rcs")
                .arg(&archive)
                .arg(&inputs[0]),
        );
        let third = root.path().join("shrink-2.ll");
        let third_source = sources[2].replace("declare i32 @group()", "$group = comdat largest\n@tag = global i32 1, comdat($group)\ndefine i32 @group() comdat { ret i32 1 }");
        std::fs::write(&third, format!("{third_source}\ndeclare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)\ndefine void @trigger(ptr %d, ptr %s, i64 %n) {{ call void @llvm.memcpy.p0.p0.i64(ptr %d, ptr %s, i64 %n, i1 false)\nret void }}\n")).unwrap();
        success(
            Command::new(&clang)
                .args(["--target=x86_64-pc-windows-msvc", "-O0", "-c"])
                .arg(format!("-flto={mode}"))
                .arg(&third)
                .arg("-o")
                .arg(&inputs[2]),
        );
        let late = vec![inputs[1].clone(), inputs[2].clone(), archive];
        success(
            link(bald, &late, &output, true)
                .args(["/export:answer", "/export:trigger"])
                .arg(format!("--lto-library={}", lib.display()))
                .arg(format!("--lto-adapter={}", helper.display())),
        );
        assert_eq!(
            exported_word(&output, "tag", &readobj),
            13,
            "{mode} late native winner"
        );
        assert_eq!(
            exported_bytes(&output, "answer", &readobj, 1),
            [0xe9],
            "{mode} recompiled after extraction"
        );

        // One IR input still needs selection against native contributions;
        // automatic discovery must use the helper for this case as well.
        let ir = root.path().join("single.ll");
        std::fs::write(&ir, source("largest", 1, 7, 7)).unwrap();
        let ir_object = ir.with_extension("bc");
        success(
            Command::new(&clang)
                .args(["--target=x86_64-pc-windows-msvc", "-O2", "-c"])
                .arg(format!("-flto={mode}"))
                .arg(&ir)
                .arg("-o")
                .arg(&ir_object),
        );
        let single = vec![inputs[0].clone(), ir_object];
        success(
            link(&installed, &single, &output, true)
                .env_remove("BALD_LTO_ADAPTER")
                .arg(format!("--lto-library={}", lib.display())),
        );
        assert_eq!(
            exported_word(&output, "tag", &readobj),
            13,
            "{mode} single IR/native selection"
        );

        // Reject every associate, including private data and aliases. A live
        // reference outside the discarded group must not resurrect its body.
        inputs.clear();
        for i in 0..2 {
            let file = root.path().join(format!("associate-{i}.ll"));
            let extra = if i == 1 {
                "@hidden = private global i32 99, comdat($group)\n@lostalias = alias i32, ptr @hidden\ndefine i32 @answer() { %x = load volatile i32, ptr @hidden\nret i32 %x }\n"
            } else {
                ""
            };
            std::fs::write(
                &file,
                format!("{}{extra}", source("largest", 2 - i, 7, i as u32)),
            )
            .unwrap();
            let object = file.with_extension("bc");
            success(
                Command::new(&clang)
                    .args(["--target=x86_64-pc-windows-msvc", "-O2", "-c"])
                    .arg(format!("-flto={mode}"))
                    .arg(&file)
                    .arg("-o")
                    .arg(&object),
            );
            inputs.push(object);
        }
        let failure = link(bald, &inputs, &output, true)
            .args(["/export:answer", "/export:lostalias"])
            .arg(format!("--lto-library={}", lib.display()))
            .arg(format!("--lto-adapter={}", helper.display()))
            .output()
            .unwrap();
        assert!(
            !failure.status.success(),
            "{mode}: resurrected a rejected associate"
        );
        assert!(
            String::from_utf8_lossy(&failure.stderr).contains("undefined"),
            "{failure:?}"
        );
        checked += 7;
    }
    eprintln!("{checked} COMDAT cases passed through full/Thin/mixed LTO and native COFF");
}

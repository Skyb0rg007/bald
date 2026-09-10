use super::*;

fn functions(names: &[&str]) -> String {
    names.iter().map(|name| format!(
        ".section .text,\"xr\",discard,{name}\n.globl {name}\n{name}:\nmovl $42, %eax\nretq\n"
    )).collect()
}

fn caller(t: &P, names: &[&str]) -> std::path::PathBuf {
    let mut source =
        String::from(".text\n.globl mainCRTStartup\nmainCRTStartup:\nsubq $40, %rsp\n");
    for name in names {
        source += &format!("callq {name}\n");
    }
    source += "addq $40, %rsp\nretq\n.addrsig\n";
    t.cc("entry.s", &source)
}

fn targets(image: &Path, count: usize) -> Vec<u64> {
    let first = exports(image)["mainCRTStartup"] + 4;
    let bytes = read_at_rva(image, first, count * 5);
    bytes
        .chunks_exact(5)
        .enumerate()
        .map(|(i, call)| {
            assert_eq!(call[0], 0xe8);
            (first as i64
                + (i as i64 + 1) * 5
                + i32::from_le_bytes(call[1..].try_into().unwrap()) as i64) as u64
        })
        .collect()
}

#[test]
fn safe_icf_folds_only_address_insignificant_functions_and_protects_exports() {
    if !available() {
        return;
    }
    let t = P::new();
    let names = ["a", "b", "taken_a", "taken_b"];
    let entry = caller(&t, &names);
    let code = t.cc(
        "code.s",
        &(functions(&names) + ".addrsig\n.addrsig_sym taken_a\n.addrsig_sym taken_b\n"),
    );
    for gc in ["/OPT:REF", "/OPT:NOREF"] {
        for mode in ["safe", "all", "none"] {
            link(
                &t,
                "app.exe",
                &[&entry, &code],
                &[gc, &format!("--icf={mode}")],
                &["mainCRTStartup"],
            );
            let actual = targets(&t.path("app.exe"), names.len());
            assert_eq!(actual[0] == actual[1], mode != "none", "{mode}: {actual:?}");
            assert_eq!(actual[2] == actual[3], mode == "all", "{mode}: {actual:?}");
            if mode == "safe" {
                assert_ne!(actual[0], actual[2]);
                // LLD provides an independent address-equivalence oracle.
                run(Command::new("lld-link")
                    .args([
                        "/entry:mainCRTStartup",
                        "/subsystem:console",
                        "/nodefaultlib",
                        "/export:mainCRTStartup",
                        gc,
                        "/opt:safeicf",
                    ])
                    .arg(format!("/out:{}", t.path("reference.exe").display()))
                    .args([&entry, &code]));
                let reference = targets(&t.path("reference.exe"), names.len());
                for i in 0..names.len() {
                    for j in 0..names.len() {
                        assert_eq!(actual[i] == actual[j], reference[i] == reference[j]);
                    }
                }
                link(
                    &t,
                    "native-option.exe",
                    &[&entry, &code],
                    &[gc, "/OPT:SAFEICF"],
                    &["mainCRTStartup"],
                );
                assert_eq!(targets(&t.path("native-option.exe"), names.len()), actual);
            }
            if let Some(mut run) = pe_command(&t.path("app.exe")) {
                assert_eq!(run.status().unwrap().code(), Some(42));
            }
        }
    }
    for extra in [
        vec!["/EXPORT:public_a=a"],
        vec!["--dll", "--export-all-symbols"],
    ] {
        let mut flags = vec!["--icf=safe"];
        flags.extend(extra);
        link(&t, "app.exe", &[&entry, &code], &flags, &["mainCRTStartup"]);
        let actual = targets(&t.path("app.exe"), names.len());
        assert_ne!(actual[0], actual[1], "exports must keep addresses distinct");
    }
}

#[test]
fn safe_icf_propagates_external_significance_and_aliases() {
    if !available() {
        return;
    }
    let t = P::new();
    let names = ["a", "b", "c"];
    let entry = caller(&t, &names);
    let code = t.cc("code.s", &(functions(&names) + ".addrsig\n"));
    for (kind, source) in [
        ("unknown", ".data\n.quad a\n"),
        ("known", ".data\n.quad a\n.addrsig\n.addrsig_sym a\n"),
        (
            "weak",
            ".weak alias\n.set alias, a\n.data\n.quad alias\n.addrsig\n.addrsig_sym alias\n",
        ),
        (
            "alternate",
            ".section .drectve,\"yn\"\n.ascii \" /alternatename:alias=next /alternatename:next=a\"\n.data\n.quad alias\n.addrsig\n.addrsig_sym alias\n",
        ),
    ] {
        let reference = t.cc(&format!("{kind}.s"), source);
        link(
            &t,
            "app.exe",
            &[&entry, &code, &reference],
            &["--icf=safe"],
            &["mainCRTStartup"],
        );
        let actual = targets(&t.path("app.exe"), names.len());
        assert_ne!(actual[0], actual[1], "{kind}: {actual:?}");
        assert_eq!(actual[1], actual[2], "{kind}: {actual:?}");
    }
    let no_table = t.cc("unknown_code.s", &functions(&names));
    link(
        &t,
        "app.exe",
        &[&entry, &no_table],
        &["--icf=safe"],
        &["mainCRTStartup"],
    );
    let actual = targets(&t.path("app.exe"), names.len());
    assert_ne!(actual[0], actual[1]);
    assert_ne!(actual[1], actual[2]);
}

#[test]
fn safe_icf_local_address_in_discarded_comdat_protects_selected_definition() {
    if !available() {
        return;
    }
    let t = P::new();
    let names = ["a", "b", "c"];
    let entry = caller(&t, &names);
    let code = t.cc("code.s", &(functions(&names) + ".addrsig\n"));
    let discarded = t.cc(
        "discarded.s",
        &(functions(&["a"]) + "local_alias:\n.addrsig\n.addrsig_sym local_alias\n"),
    );
    link(
        &t,
        "app.exe",
        &[&entry, &code, &discarded],
        &["--icf=safe"],
        &["mainCRTStartup"],
    );
    let actual = targets(&t.path("app.exe"), names.len());
    assert_ne!(actual[0], actual[1]);
    assert_eq!(actual[1], actual[2]);
}

#[test]
fn safe_icf_rejects_malformed_address_significance_without_replacing_output() {
    if !available() {
        return;
    }
    let t = P::new();
    let entry = caller(&t, &["a", "b"]);
    for data in ["128", "255,255,255,255,255,255,255,255,255,255", "127"] {
        let code = t.cc(
            "bad.s",
            &(functions(&["a", "b"]) + &format!(".section .llvm_addrsig,\"yn\"\n.byte {data}\n")),
        );
        std::fs::write(t.path("app.exe"), b"previous output").unwrap();
        let output = Command::new(bald_executable())
            .args(["--no-fork", "--icf=safe", "-e", "mainCRTStartup", "-o"])
            .arg(t.path("app.exe"))
            .args([&entry, &code])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(".llvm_addrsig"),
            "{output:?}"
        );
        assert_eq!(
            std::fs::read(t.path("app.exe")).unwrap(),
            b"previous output"
        );
    }
}

#[test]
fn safe_icf_uses_clang_metadata_and_rebuilds_after_address_significance_changes() {
    if !available() {
        return;
    }
    let t = P::new();
    let names = ["a", "b", "taken_a", "taken_b"];
    let entry = caller(&t, &names);
    let source = "__declspec(noinline) int a(void){return 42;} __declspec(noinline) int b(void){return 42;} __declspec(noinline) int taken_a(void){return 42;} __declspec(noinline) int taken_b(void){return 42;} int (*volatile p)(void)=taken_a; int (*volatile q)(void)=taken_b;";
    let compile = |address_taken: bool| {
        t.cc_flags(
            "x86_64-pc-windows-msvc",
            "code.c",
            &format!(
                "{source} {}",
                if address_taken {
                    "int (*volatile extra)(void)=a;"
                } else {
                    ""
                }
            ),
            &[
                "-O2",
                "-ffunction-sections",
                "-faddrsig",
                "-g",
                "-gcodeview",
            ],
        )
    };
    let code = compile(false);
    let mut command = Command::new(bald_executable());
    command
        .args([
            "--no-fork",
            "/entry:mainCRTStartup",
            "/export:mainCRTStartup",
            "/debug:full",
            "/incremental",
            "/opt:ref,safeicf",
            "--stats",
        ])
        .arg(format!("/out:{}", t.path("app.exe").display()))
        .arg(format!("/pdb:{}", t.path("app.pdb").display()))
        .args([&entry, &code]);
    run(command.arg("--threads=1"));
    let before = targets(&t.path("app.exe"), names.len());
    assert_eq!(before[0], before[1]);
    assert_ne!(before[2], before[3]);
    let image = std::fs::read(t.path("app.exe")).unwrap();
    let pdb = std::fs::read(t.path("app.pdb")).unwrap();
    run(command.arg("--threads=4"));
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
    assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
    let warm = command.output().unwrap();
    assert!(warm.status.success(), "{warm:?}");
    assert!(
        String::from_utf8_lossy(&warm.stderr).contains("null-link"),
        "{warm:?}"
    );
    compile(true);
    run(&mut command);
    let after = targets(&t.path("app.exe"), names.len());
    assert_ne!(after[0], after[1]);
    let image = std::fs::read(t.path("app.exe")).unwrap();
    let pdb = std::fs::read(t.path("app.pdb")).unwrap();
    run(command.env("BALD_CACHE", "0"));
    assert_eq!(std::fs::read(t.path("app.exe")).unwrap(), image);
    assert_eq!(std::fs::read(t.path("app.pdb")).unwrap(), pdb);
}

#[test]
fn safe_icf_on_arm64_matches_lld_with_compiler_metadata() {
    if !available() {
        return;
    }
    let t = P::new();
    let entry = t.cc_arm64("entry.s", ".text\n.globl mainCRTStartup\nmainCRTStartup:\nstp x29, x30, [sp, #-16]!\nbl a\nbl b\nbl taken_a\nbl taken_b\nldp x29, x30, [sp], #16\nret\n.addrsig\n");
    let code = t.cc_flags("aarch64-pc-windows-msvc", "code.c",
        "int a(void){return 42;} int b(void){return 42;} int taken_a(void){return 42;} int taken_b(void){return 42;} int (*volatile p)(void)=taken_a; int (*volatile q)(void)=taken_b;",
        &["-O2", "-ffunction-sections", "-faddrsig"]);
    link(
        &t,
        "app.exe",
        &[&entry, &code],
        &["/OPT:REF,SAFEICF"],
        &["mainCRTStartup"],
    );
    run(Command::new("lld-link")
        .args([
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/nodefaultlib",
            "/export:mainCRTStartup",
            "/opt:ref,safeicf",
        ])
        .arg(format!("/out:{}", t.path("reference.exe").display()))
        .args([&entry, &code]));
    for name in ["app.exe", "reference.exe"] {
        let image = t.path(name);
        let first = exports(&image)["mainCRTStartup"] + 4;
        let code = read_at_rva(&image, first, 16);
        let targets: Vec<_> = code
            .chunks_exact(4)
            .enumerate()
            .map(|(i, bytes)| {
                let insn = u32::from_le_bytes(bytes.try_into().unwrap());
                assert_eq!(insn & 0xfc00_0000, 0x9400_0000);
                let displacement = ((insn << 6) as i32 >> 4) as i64;
                first as i64 + i as i64 * 4 + displacement
            })
            .collect();
        assert_eq!(targets[0], targets[1], "{name}: {targets:?}");
        assert_ne!(targets[2], targets[3], "{name}: {targets:?}");
        assert_ne!(targets[0], targets[2], "{name}: {targets:?}");
    }
}

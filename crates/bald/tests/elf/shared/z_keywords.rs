//! GNU ld's `-z` keywords, each checked against what ld writes.

use super::*;

fn write(t: &TestDir, name: &str, source: &str) {
    std::fs::write(t.path(name), source).unwrap();
}

fn cc(t: &TestDir, flags: &[&str], source: &str, object: &str) {
    output_ok(
        Command::new("cc")
            .current_dir(t.dir.path())
            .args(flags)
            .args(["-c", source, "-o", object]),
        "cc",
    );
}

fn bald(t: &TestDir, args: &[&str]) -> Output {
    Command::new(bald_executable())
        .current_dir(t.dir.path())
        .args(args)
        .output()
        .unwrap()
}

fn bald_ok(t: &TestDir, args: &[&str]) -> Output {
    let output = bald(t, args);
    assert_success(&output);
    output
}

#[test]
fn globalaudit_and_unique_set_their_loader_flags() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    write(&t, "a.c", "int f(void) { return 1; }\n");
    cc(&t, &["-fPIC"], "a.c", "a.o");
    bald_ok(
        &t,
        &[
            "-shared",
            "-z",
            "unique",
            "-z",
            "globalaudit",
            "a.o",
            "-o",
            "a.so",
        ],
    );
    let dynamic = readelf_stdout(&["-dW"], &t.path("a.so"));
    assert!(
        dynamic.contains("(GNU_FLAGS_1)") && dynamic.contains("UNIQUE"),
        "{dynamic}"
    );
    assert!(dynamic.contains("GLOBAUDIT"), "{dynamic}");
}

#[test]
fn relocatable_symbol_options() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    write(&t, "c.c", "int c;\n");
    cc(&t, &["-fcommon"], "c.c", "c.o");
    for (z, kind) in [("common", "COMMON"), ("nocommon", "OBJECT")] {
        bald_ok(&t, &["-r", "-z", z, "c.o", "-o", "r.o"]);
        let symbols = readelf_stdout(&["-sW"], &t.path("r.o"));
        let line = symbols.lines().find(|l| l.ends_with(" c")).unwrap();
        assert!(line.contains(kind), "{z}: {line}");
    }
    // -z unique-symbol numbers every local name, in a relocatable link and a
    // final one alike.
    for (name, body) in [("u1.c", "return 1;"), ("u2.c", "return 2;")] {
        write(
            &t,
            name,
            &format!(
                "static int foo(void) {{ {body} }}\nint g_{}(void) {{ return foo(); }}\n",
                &name[..2]
            ),
        );
        cc(&t, &["-O0", "-fPIC"], name, &name.replace(".c", ".o"));
    }
    bald_ok(
        &t,
        &["-r", "-z", "unique-symbol", "u1.o", "u2.o", "-o", "u.o"],
    );
    bald_ok(
        &t,
        &[
            "-shared",
            "-z",
            "unique-symbol",
            "u1.o",
            "u2.o",
            "-o",
            "u.so",
        ],
    );
    for output in ["u.o", "u.so"] {
        let symbols = readelf_stdout(&["-sW"], &t.path(output));
        for name in [" foo.0", " foo.1"] {
            assert!(
                symbols.lines().any(|l| l.ends_with(name)),
                "{output}: {symbols}"
            );
        }
        assert!(!symbols.lines().any(|l| l.ends_with(" foo")), "{output}");
    }
}

#[test]
fn call_nop_pads_a_relaxed_got_call() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    write(&t, "g.c", "void f(void);\nvoid g(void) { f(); }\n");
    write(&t, "f.c", "void f(void) {}\n");
    cc(
        &t,
        &["-O1", "-fno-plt", "-fPIE", "-fcf-protection=none"],
        "g.c",
        "g.o",
    );
    cc(&t, &["-O1", "-fcf-protection=none"], "f.c", "f.o");
    let call_bytes = |z: Option<&str>| {
        let mut args = vec!["-e", "g", "g.o", "f.o", "-o", "out"];
        if let Some(z) = z {
            args.extend(["-z", z]);
        }
        bald_ok(&t, &args);
        let data = std::fs::read(t.path("out")).unwrap();
        // The relaxed call is the only 0xe8 next to a pad byte in `g`: find
        // `g`'s six bytes after its `sub $8,%rsp`.
        let sub = data
            .windows(4)
            .position(|w| w == [0x48, 0x83, 0xec, 0x08])
            .unwrap();
        data[sub + 4..sub + 10].to_vec()
    };
    let disp = |bytes: &[u8], at: usize| i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let default = call_bytes(None);
    assert_eq!(&default[..2], &[0x67, 0xe8]);
    let suffix = call_bytes(Some("call-nop=suffix-nop"));
    assert_eq!((suffix[0], suffix[5]), (0xe8, 0x90));
    // The call ends a byte earlier, so it reaches one byte further.
    assert_eq!(disp(&suffix, 1), disp(&default, 2) + 1);
    let prefix = call_bytes(Some("call-nop=prefix-0x2e"));
    assert_eq!(&prefix[..2], &[0x2e, 0xe8]);
    let byte = call_bytes(Some("call-nop=suffix-144"));
    assert_eq!((byte[0], byte[5]), (0xe8, 144));
}

#[test]
fn x86_feature_properties_and_reports() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    write(&t, "a.c", "int f(void) { return 1; }\n");
    cc(&t, &["-fPIC", "-fcf-protection"], "a.c", "a.o");
    let notes = |args: &[&str]| {
        let mut all = vec!["-shared", "a.o", "-o", "a.so"];
        all.extend(args);
        bald_ok(&t, &all);
        readelf_stdout(&["-nW"], &t.path("a.so"))
    };
    assert!(notes(&["-z", "lam-u48"]).contains("IBT, SHSTK, LAM_U48, LAM_U57"));
    assert!(notes(&["-z", "lam-u57"]).contains("IBT, SHSTK, LAM_U57"));
    assert!(
        notes(&["-z", "indirect-extern-access"]).contains("1_needed: indirect external access")
    );
    let refused = bald(
        &t,
        &["-shared", "a.o", "-o", "a.so", "-z", "lam-u48-report=error"],
    );
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("LAM_U48"),
        "{refused:?}"
    );
    let warned = bald_ok(
        &t,
        &["-shared", "a.o", "-o", "a.so", "-z", "lam-report=warning"],
    );
    let stderr = String::from_utf8_lossy(&warned.stderr);
    assert!(
        stderr.contains("LAM_U48") && stderr.contains("LAM_U57"),
        "{stderr}"
    );
    // -z isa-level-report names each input's levels in binutils' words.
    write(
        &t,
        "isa.s",
        ".section .note.gnu.property,\"a\"\n.p2align 3\n.long 4, 16, 5\n.asciz \"GNU\"\n\
         .long 0xc0008002, 4, 6, 0\n.text\n.globl g\ng: ret\n",
    );
    cc(&t, &[], "isa.s", "isa.o");
    let report = bald_ok(
        &t,
        &[
            "-shared",
            "isa.o",
            "-o",
            "i.so",
            "-z",
            "isa-level-report=all",
        ],
    );
    assert!(
        String::from_utf8_lossy(&report.stderr)
            .contains("isa.o: x86 ISA needed: x86-64-v2, x86-64-v3"),
        "{report:?}"
    );
}

#[test]
fn report_relative_reloc_names_each_relative_record() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    write(&t, "r.c", "static int y;\nint *q = &y;\n");
    cc(&t, &["-fPIC"], "r.c", "r.o");
    let output = bald_ok(
        &t,
        &[
            "-shared",
            "-z",
            "report-relative-reloc",
            "r.o",
            "-o",
            "r.so",
        ],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let line = stderr.lines().next().unwrap_or_default();
    assert!(
        line.starts_with("r.so: R_X86_64_RELATIVE (offset: 0x"),
        "{stderr}"
    );
    assert!(
        line.ends_with("against '.bss' for section '.data.rel.local' in r.o"),
        "{stderr}"
    );
}

#[test]
fn noreloc_overflow_makes_a_pic_r_x86_64_32_relative() {
    if !elf_x86_64_host() {
        return;
    }
    // GNU ld's -z noreloc-overflow: a position-independent image's
    // R_X86_64_32 to its own data becomes R_X86_64_RELATIVE (with
    // DT_TEXTREL, rejected under -z text) instead of an error.
    let t = TestDir::new();
    write(&t, "r.c", "static int v;\nint *p(void) { return &v; }\n");
    cc(&t, &["-O2", "-fno-pic"], "r.c", "r.o");
    assert!(!bald(&t, &["-shared", "r.o", "-o", "r.so"]).status.success());
    let refused = bald(
        &t,
        &[
            "-shared",
            "-z",
            "text",
            "-z",
            "noreloc-overflow",
            "r.o",
            "-o",
            "r.so",
        ],
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("in read-only section"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    bald_ok(
        &t,
        &[
            "-shared",
            "-z",
            "noreloc-overflow",
            "-z",
            "notext",
            "r.o",
            "-o",
            "r.so",
        ],
    );
    let relocations = readelf_stdout(&["-rW"], &t.path("r.so"));
    assert!(relocations.contains("R_X86_64_RELATIVE"), "{relocations}");
    assert!(readelf_stdout(&["-dW"], &t.path("r.so")).contains("TEXTREL"));
    let both = [
        "-shared",
        "-z",
        "noreloc-overflow",
        "-z",
        "notext",
        "-z",
        "pack-relative-relocs",
        "r.o",
    ];
    // F569: unencodable 32-bit relatives stay in RELA alongside RELR.
    bald_ok(&t, &both);
    let relocs = readelf_stdout(&["-rW"], &t.path("a.out"));
    assert!(relocs.contains("R_X86_64_RELATIVE"), "{relocs}");
}

#[test]
fn force_ibt_marks_the_output_and_names_inputs_without_ibt() {
    if !elf_x86_64_host() {
        return;
    }
    // As lld: the output is IBT with landing pads in its PLT, and each input
    // lacking IBT draws a warning, unless -z cet-report already reports it.
    let t = TestDir::new();
    write(&t, "n.c", "void ext(void);\nvoid g(void) { ext(); }\n");
    cc(&t, &["-fPIC", "-fcf-protection=none"], "n.c", "n.o");
    let link = |args: &[&str]| {
        let mut all = vec!["-shared", "n.o", "-o", "n.so", "-z", "force-ibt"];
        all.extend(args);
        let out = bald_ok(&t, &all);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let stderr = link(&[]);
    assert!(
        stderr.contains("n.o: -z force-ibt: missing GNU_PROPERTY_X86_FEATURE_1_IBT")
            && !stderr.contains("ignored"),
        "{stderr}"
    );
    let notes = readelf_stdout(&["-nW"], &t.path("n.so"));
    assert!(notes.contains("x86 feature: IBT"), "{notes}");
    let plt = readelf_stdout(&["-x", ".plt"], &t.path("n.so"));
    assert!(plt.contains("f30f1efa"), "{plt}");
    let stderr = link(&["-z", "cet-report=warning"]);
    assert!(
        !stderr.contains("force-ibt") && stderr.contains("-z cet-report: missing"),
        "{stderr}"
    );
}

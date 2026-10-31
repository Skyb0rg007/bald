#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{bald_ok, readelf_stdout};

#[test]
fn exported_waived_strong_is_loader_bound() {
    let mut t = TestDir::new();
    let obj = t.obj(
        "main.s",
        ".globl _start\n_start: mov missing@GOTPCREL(%rip),%rax; call missing@PLT; ret\n",
        &[],
    );
    let list = t.path("dynamic.list");
    std::fs::write(&list, "{ missing; };").unwrap();
    let list_flag = format!("--dynamic-list={}", list.display());
    for export in ["-E", "--export-dynamic-symbol=missing", &list_flag] {
        let image = t.path("main");
        bald_ok(
            &image,
            &[
                "-pie",
                export,
                "--unresolved-symbols=ignore-all",
                "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
            ],
            &[&obj],
        );
        let rel = readelf_stdout(&["-Wr"], &image);
        assert!(rel.contains("GLOB_DAT") && rel.contains("missing"), "{rel}");
    }
}

#[test]
fn forced_dso_definition_remains_an_import() {
    let mut t = TestDir::new();
    let obj = t.obj("lib.s", ".globl foo\n.type foo,@function\nfoo: ret\n", &[]);
    let lib = t.path("lib.so");
    let versions = t.path("versions");
    std::fs::write(&versions, "VA { global: foo; }; ").unwrap();
    let version_flag = format!("--version-script={}", versions.display());
    bald_ok(&lib, &["-shared", &version_flag], &[&obj]);
    let image = t.path("main.so");
    bald_ok(&image, &["-shared", "-u", "foo"], &[&lib]);
    let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &image);
    assert!(
        dynsym.contains("foo@VA") && dynsym.contains("UND"),
        "{dynsym}"
    );
    assert!(readelf_stdout(&["-WV"], &image).contains("VA"));
}

#[test]
fn weak_readonly_words_preserve_loader_got() {
    let mut t = TestDir::new();
    let obj = t.obj("weak.s", ".weak wk\n.globl _start\n_start: mov wk@GOTPCREL(%rip),%rax; ret\n.section .rodata\n.quad wk+3\n", &[]);
    let def = t.obj("lib.s", ".globl unused\nunused: ret\n", &[]);
    let lib = t.path("lib.so");
    bald_ok(&lib, &["-shared"], &[&def]);
    for mode in ["-pie", "-no-pie"] {
        let image = t.path("main");
        bald_ok(
            &image,
            &[mode, "--dynamic-linker=/lib64/ld-linux-x86-64.so.2"],
            &[&obj, &lib],
        );
        let rel = readelf_stdout(&["-Wr"], &image);
        assert!(rel.contains("GLOB_DAT"), "{mode}: {rel}");
        if mode == "-pie" {
            assert!(rel.contains("R_X86_64_64"), "{rel}");
        }
    }
}

#[test]
fn gc_ignores_unused_visibility_declarations() {
    let mut t = TestDir::new();
    for visibility in ["hidden", "protected", "internal"] {
        let obj = t.obj(
            "vis.s",
            &format!(".globl _start\n_start: ret\n.globl missing\n.{visibility} missing\n"),
            &[],
        );
        for mode in ["-pie", "-no-pie", "-shared"] {
            bald_ok(&t.path("main"), &[mode, "--gc-sections"], &[&obj]);
        }
    }
}

#[test]
fn dropped_weak_provider_matches_no_provider() {
    let mut t = TestDir::new();
    let def = t.obj("lib.s", ".globl baz\n.type baz,@function\nbaz: ret\n", &[]);
    let lib = t.path("lib.so");
    bald_ok(&lib, &["-shared"], &[&def]);
    let obj = t.obj(
        "main.s",
        ".weak baz\n.globl _start\n_start: call baz@PLT; ret\n.data\n.quad baz\n",
        &[],
    );
    for mode in ["-pie", "-no-pie"] {
        let plain = t.path("plain");
        let dropped = t.path("dropped");
        let args = [
            mode,
            "-z",
            "dynamic-undefined-weak",
            "--as-needed",
            "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
        ];
        bald_ok(&plain, &args, &[&obj]);
        bald_ok(&dropped, &args, &[&lib, &obj]);
        assert_eq!(
            readelf_stdout(&["-Wr"], &plain),
            readelf_stdout(&["-Wr"], &dropped)
        );
    }
}

#[test]
fn ignored_regular_weak_exempts_dso_undefined() {
    let mut t = TestDir::new();
    let def = t.obj(
        "lib.s",
        ".globl f\nf: mov zz@GOTPCREL(%rip),%rax; ret\n",
        &[],
    );
    let lib = t.path("lib.so");
    bald_ok(&lib, &["-shared"], &[&def]);
    let obj = t.obj(
        "main.s",
        ".weak zz\n.globl _start\n_start: mov zz@GOTPCREL(%rip),%rax; ret\n",
        &[],
    );
    bald_ok(
        &t.path("main"),
        &["--unresolved-symbols=ignore-in-object-files"],
        &[&obj, &lib],
    );
}

#[test]
fn i386_weak_pcrel_word_keeps_dynamic_relocation() {
    let mut t = TestDir::new();
    let obj = t.obj(
        "main.s",
        ".weak wk\n.globl _start\n_start: ret\n.data\n.long wk - .\n",
        &["-m32"],
    );
    let image = t.path("main");
    bald_ok(
        &image,
        &[
            "-m",
            "elf_i386",
            "-pie",
            "--dynamic-linker=/lib/ld-linux.so.2",
        ],
        &[&obj],
    );
    let rel = readelf_stdout(&["-Wr"], &image);
    assert!(rel.contains("R_386_PC32") && rel.contains("wk"), "{rel}");
}

#[test]
fn i386_readonly_absolute_weak_does_not_settle_got() {
    let mut t = TestDir::new();
    let def = t.obj("lib.s", ".globl unused\nunused: ret\n", &["-m32"]);
    let lib = t.path("lib.so");
    bald_ok(&lib, &["-m", "elf_i386", "-shared"], &[&def]);
    let obj = t.obj("weak.s", ".weak wk\n.globl _start\n_start: mov wk@GOT(%ebx),%eax; ret\n.section .rodata\n.long wk+3\n.long wk-.\n", &["-m32"]);
    let image = t.path("main");
    bald_ok(&image, &["-m", "elf_i386", "-no-pie"], &[&obj, &lib]);
    let rel = readelf_stdout(&["-Wr"], &image);
    assert!(
        rel.contains("R_386_GLOB_DAT") && rel.contains("wk"),
        "{rel}"
    );
}

#[test]
fn dso_reference_keeps_waived_regular_name_dynamic() {
    let mut t = TestDir::new();
    let def = t.obj(
        "lib.s",
        ".globl use_missing\nuse_missing: call missing@PLT; ret\n",
        &[],
    );
    let lib = t.path("lib.so");
    bald_ok(&lib, &["-shared"], &[&def]);
    let obj = t.obj(
        "main.s",
        ".globl _start\n_start: call missing@PLT; ret\n",
        &[],
    );
    let image = t.path("main");
    bald_ok(
        &image,
        &["-pie", "--unresolved-symbols=ignore-in-object-files"],
        &[&obj, &lib],
    );
    let rel = readelf_stdout(&["-Wr"], &image);
    assert!(
        rel.contains("JUMP_SLOT") && rel.contains("missing"),
        "{rel}"
    );
}

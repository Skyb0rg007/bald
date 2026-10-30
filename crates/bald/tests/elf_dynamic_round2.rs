//! Dynamic linking and version scripts on x86-64, checked against GNU ld
//! 2.42 and LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn link(t: &TestDir, lld: bool, output: &str, args: &[&str], inputs: &[&Path]) -> Output {
    let program = if lld {
        let lld = t.path("ld.lld");
        if !lld.exists() {
            std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
        }
        lld
    } else {
        bald_executable()
    };
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-o"])
        .arg(t.path(output))
        .args(args)
        .args(inputs)
        .output()
        .unwrap()
}

fn success(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stderr}");
    stderr
}

fn failure(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success(), "linked unexpectedly");
    stderr
}

fn script(t: &TestDir, name: &str, text: &str) -> String {
    std::fs::write(t.path(name), text).unwrap();
    format!("--version-script={}", t.path(name).display())
}

fn shared(t: &TestDir, name: &str, object: &Path) -> PathBuf {
    success(&link(t, false, name, &["-shared"], &[object]));
    t.path(name)
}

fn dynsym(t: &TestDir, output: &str) -> String {
    readelf_stdout(&["--dyn-syms", "-W"], &t.path(output))
}

/// A `.symver` definition's own node's `local:` patterns hide it in lld as
/// in GNU ld, so a retired version leaves the export table.
#[test]
fn lld_local_patterns_hide_non_default_symver_definitions() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "lib.s",
        ".text\n.globl foo_old, foo_new\nfoo_old: ret\nfoo_new: ret\n\
         .symver foo_old, foo@V1\n.symver foo_new, foo@@V2\n",
        &[],
    );
    let ver = script(
        &t,
        "lib.ver",
        "V1 { local: *; };\nV2 { global: foo; } V1;\n",
    );
    for lld in [false, true] {
        success(&link(&t, lld, "lib.so", &["-shared", &ver], &[&object]));
        let syms = dynsym(&t, "lib.so");
        assert!(syms.contains("foo@@V2"), "lld={lld}: {syms}");
        assert!(!syms.contains("foo@V1"), "lld={lld}: {syms}");
    }
}

/// A name both `local:` and `global:` in two nodes is GNU ld's "duplicate
/// expression" error; lld warns and keeps the first assignment.
#[test]
fn lld_warns_about_a_name_both_local_and_global() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("a.s", ".text\n.globl foo, bar\nfoo: ret\nbar: ret\n", &[]);
    let ver = script(
        &t,
        "a.ver",
        "V1 { local: foo; };\nV2 { global: foo; bar; };\n",
    );
    let error = failure(&link(&t, false, "a.so", &["-shared", &ver], &[&object]));
    assert!(error.contains("duplicate expression `foo'"), "{error}");
    let stderr = success(&link(&t, true, "a.so", &["-shared", &ver], &[&object]));
    assert!(
        stderr.contains("attempt to reassign symbol 'foo' of VER_NDX_LOCAL to version 'V2'"),
        "{stderr}"
    );
    let syms = dynsym(&t, "a.so");
    assert!(syms.contains("bar@@V2"), "{syms}");
    assert!(!syms.contains(" foo"), "{syms}");
}

/// lld's undefined-version check finds a `local:` name's `name@NODE`
/// definition, as its assignment does.
#[test]
fn lld_local_names_may_have_only_versioned_definitions() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "t.s",
        ".text\n.globl a1, a2, bar, baz\na1: ret\na2: ret\nbar: ret\nbaz: ret\n\
         .symver a1, foo@V1\n.symver a2, foo@V2\n",
        &[],
    );
    let ver = script(
        &t,
        "t.ver",
        "V1 { global: bar; local: foo; };\nV2 { global: baz; };\n",
    );
    success(&link(&t, true, "t.so", &["-shared", &ver], &[&object]));
    let syms = dynsym(&t, "t.so");
    assert!(syms.contains("foo@V2"), "{syms}");
    assert!(!syms.contains("foo@V1"), "{syms}");
    // A name nothing defines in any form is still refused.
    let ver = script(
        &t,
        "u.ver",
        "V1 { global: bar; local: nosuch; };\nV2 { global: baz; };\n",
    );
    let error = failure(&link(&t, true, "t.so", &["-shared", &ver], &[&object]));
    assert!(error.contains("nosuch"), "{error}");
}

/// GNU ld binds no STB_GNU_UNIQUE definition symbolically, so every library
/// shares the loader's one copy; lld binds it locally like any other.
#[test]
fn gnu_unique_objects_stay_preemptible_under_symbolic_binding() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "u.s",
        ".section .data.uvar,\"awG\",@progbits,uvar,comdat\n.globl uvar\n\
         .type uvar, @gnu_unique_object\n.size uvar, 4\nuvar: .long 0\n\
         .text\n.globl bump\nbump: movq uvar@GOTPCREL(%rip), %rax\n incl (%rax)\n ret\n",
        &[],
    );
    std::fs::write(t.path("dl.list"), "{ bump; };\n").unwrap();
    let list = format!("--dynamic-list={}", t.path("dl.list").display());
    for flag in ["-Bsymbolic", "-Bsymbolic-functions", list.as_str()] {
        for lld in [false, true] {
            success(&link(&t, lld, "u.so", &["-shared", flag], &[&object]));
            let relocs = readelf_stdout(&["-rW"], &t.path("u.so"));
            // -Bsymbolic-functions leaves data preemptible in both.
            let preemptible = !lld || flag == "-Bsymbolic-functions";
            assert_eq!(
                relocs.contains("uvar"),
                preemptible,
                "{flag} lld={lld}: {relocs}"
            );
        }
    }
}

/// A position-dependent executable's undefined weak symbols are 0 in the
/// words and code that name them, with no dynamic relocation (GNU ld and
/// LLD 23); only a GOT entry is left for the loader.
#[test]
fn non_pie_undefined_weak_words_resolve_to_zero() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let other = t.obj("o.s", ".text\n.globl other\nother: ret\n", &[]);
    let library = shared(&t, "libo.so", &other);
    let main = t.obj(
        "m.s",
        ".weak wfn, wvar, wgot\n.text\n.globl _start\n_start: call other\n\
         movl $wvar, %eax\n movl $wfn, %eax\n movl wvar(%rip), %eax\n\
         movq wgot@GOTPCREL(%rip), %rax\n ret\n\
         .data\n.quad wfn\n.quad wvar\n",
        &[],
    );
    for lld in [false, true] {
        success(&link(&t, lld, "m", &[], &[&main, &library]));
        let relocs = readelf_stdout(&["-rW"], &t.path("m"));
        assert!(
            !relocs.contains("wfn") && !relocs.contains("wvar"),
            "lld={lld}: {relocs}"
        );
        assert!(relocs.contains("wgot"), "lld={lld}: {relocs}");
    }
}

/// `-u` makes no --as-needed library needed, but an object's reference
/// does, before GNU ld reaches the archive: the library's definition then
/// stands and the member stays out.
#[test]
fn command_line_roots_find_an_as_needed_definition_an_object_needs() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let dso = t.obj("d.s", ".data\n.globl y\ny: .long 1\n", &[]);
    let library = shared(&t, "libd.so", &dso);
    let member = t.obj(
        "a.s",
        ".data\n.globl y, other_arc\ny: .long 3\nother_arc: .long 3\n",
        &[],
    );
    let archive = t.path("liba.a");
    let ar = Command::new("ar")
        .arg("rc")
        .arg(&archive)
        .arg(&member)
        .status();
    assert!(ar.unwrap().success());
    let refers = t.obj(
        "m.s",
        ".text\n.globl _start\n_start: movq y@GOTPCREL(%rip), %rax\n ret\n",
        &[],
    );
    let alone = t.obj("n.s", ".text\n.globl _start\n_start: ret\n", &[]);
    for (main, extracted) in [(&refers, false), (&alone, true)] {
        let args = ["-pie", "--as-needed"];
        let inputs = [
            main.as_path(),
            &library,
            Path::new("-u"),
            Path::new("y"),
            &archive,
        ];
        success(&link(&t, false, "m", &args, &inputs));
        let symtab = readelf_stdout(&["-sW"], &t.path("m"));
        assert_eq!(symtab.contains("other_arc"), extracted, "{symtab}");
    }
}

/// lld merges a shared library's reference into the executable's weak one,
/// and reports only a strong undefined symbol; GNU ld reports it.
#[test]
fn lld_executable_weak_reference_covers_a_library_reference() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib = t.obj("l.s", ".text\n.globl maybe\nmaybe: jmp foo@PLT\n", &[]);
    let library = shared(&t, "libl.so", &lib);
    let weak = t.obj(
        "m.s",
        ".weak foo\n.text\n.globl _start\n_start: call maybe@PLT\n\
         movq foo@GOTPCREL(%rip), %rax\n ret\n",
        &[],
    );
    let none = t.obj(
        "n.s",
        ".text\n.globl _start\n_start: call maybe@PLT\n ret\n",
        &[],
    );
    success(&link(&t, true, "m", &["-pie"], &[&weak, &library]));
    let error = failure(&link(&t, false, "m", &["-pie"], &[&weak, &library]));
    assert!(error.contains("undefined reference to `foo'"), "{error}");
    for lld in [false, true] {
        let error = failure(&link(&t, lld, "m", &["-pie"], &[&none, &library]));
        assert!(error.contains("foo"), "lld={lld}: {error}");
    }
}

#[test]
fn gnu_export_dynamic_preserves_explicit_shared_versions() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "versions.s",
        ".text\n.globl old, new\nold: ret\nnew: ret\n.symver old,foo@V1\n.symver new,foo@@V2\n",
        &[],
    );
    let ver = script(&t, "hidden.ver", "V1 { local: *; }; V2 { local: *; } V1;");
    for lld in [false, true] {
        for export in [false, true] {
            let mut args = vec!["-shared", &ver];
            if export {
                args.push("-E");
            }
            success(&link(&t, lld, "versions.so", &args, &[&object]));
            let syms = dynsym(&t, "versions.so");
            for name in ["foo@V1", "foo@@V2"] {
                assert_eq!(
                    syms.contains(name),
                    (!lld && export) || (lld && name == "foo@@V2"),
                    "{syms}"
                );
            }
        }
    }
}

#[test]
fn gnu_anonymous_script_hides_explicit_executable_versions() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "anon.s",
        ".text\n.globl _start,old,bar\n_start: ret\nold: ret\nbar: ret\n.symver old,foo@V0\n",
        &[],
    );
    let ver = script(&t, "anon.ver", "{ global: bar; local: *; };");
    success(&link(&t, false, "anon", &["-pie", "-E", &ver], &[&object]));
    let syms = dynsym(&t, "anon");
    assert!(syms.contains("bar"), "{syms}");
    assert!(!syms.contains("foo"), "{syms}");
    let versions = readelf_stdout(&["-V"], &t.path("anon"));
    assert!(!versions.contains("Name: V0"), "{versions}");
}

#[test]
fn gnu_got_definitions_export_only_on_riscv_and_s390() {
    let t = TestDir::new();
    for (target, expected) in [
        ("riscv64-linux-gnu", true),
        ("s390x-linux-gnu", true),
        ("aarch64-linux-gnu", false),
        ("x86_64-linux-gnu", false),
    ] {
        std::fs::write(t.path("got.c"), "int gv=5; int *get(void){return &gv;}").unwrap();
        let status = Command::new("clang")
            .args(["-target", target, "-fPIC", "-O1", "-c"])
            .arg(t.path("got.c"))
            .arg("-o")
            .arg(t.path("got.o"))
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        for lld in [false, true] {
            success(&link(
                &t,
                lld,
                "got",
                &["-pie", "-e", "get", "--dynamic-linker=/lib/ld.so"],
                &[&t.path("got.o")],
            ));
            let syms = dynsym(&t, "got");
            assert_eq!(
                syms.lines()
                    .any(|l| l.split_whitespace().last() == Some("gv")),
                expected && !lld,
                "{target} lld={lld}: {syms}"
            );
        }
    }
}

#[test]
fn gnu_symbolic_tls_binding_follows_backend() {
    let t = TestDir::new();
    for (target, local) in [
        ("powerpc64le-linux-gnu", true),
        ("powerpc-linux-gnu", true),
        ("loongarch64-linux-gnu", true),
        ("x86_64-linux-gnu", false),
        ("riscv64-linux-gnu", false),
        ("s390x-linux-gnu", false),
    ] {
        std::fs::write(
            t.path("tls.c"),
            "__thread int tlsvar=4; int get(void){return tlsvar;}",
        )
        .unwrap();
        let status = Command::new("clang")
            .args(["-target", target, "-fPIC", "-O1", "-c"])
            .arg(t.path("tls.c"))
            .arg("-o")
            .arg(t.path("tls.o"))
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        let list = t.path("list");
        std::fs::write(&list, "{ get; };").unwrap();
        for flag in [
            "-Bsymbolic-functions".to_owned(),
            format!("--dynamic-list={}", list.display()),
            "--dynamic-list-data".to_owned(),
        ] {
            success(&link(
                &t,
                false,
                "tls.so",
                &["-shared", &flag],
                &[&t.path("tls.o")],
            ));
            let relocs = readelf_stdout(&["-rW"], &t.path("tls.so"));
            assert_eq!(
                relocs.contains("tlsvar"),
                !local,
                "{target} {flag}: {relocs}"
            );
        }
    }
}

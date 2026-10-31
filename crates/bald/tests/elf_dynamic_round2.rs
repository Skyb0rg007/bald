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

fn compile_target(t: &TestDir, target: &str, source: &str) -> PathBuf {
    std::fs::write(t.path("case.c"), source).unwrap();
    let out = Command::new("clang")
        .args(["-target", target, "-fPIC", "-O1", "-c"])
        .arg(t.path("case.c"))
        .arg("-o")
        .arg(t.path("case.o"))
        .output()
        .unwrap();
    success(&out);
    t.path("case.o")
}

#[test]
fn exported_executable_tls_requires_loader_and_uses_ie_on_both_x86_backends() {
    let t = TestDir::new();
    for target in ["x86_64-linux-gnu", "i386-linux-gnu"] {
        let obj = compile_target(&t, target, "__thread int tv=9; int get(void){return tv;}");
        for loader in [false, true] {
            let mut args = vec!["-E", "-e", "get"];
            if loader {
                args.extend(["-pie", "--dynamic-linker=/lib/ld.so"]);
            }
            success(&link(&t, false, "tls-exe", &args, &[&obj]));
            let rels = readelf_stdout(&["-rW"], &t.path("tls-exe"));
            assert_eq!(rels.contains("tv"), loader, "{target}: {rels}");
            if !loader {
                let dis = Command::new("objdump")
                    .arg("-d")
                    .arg(t.path("tls-exe"))
                    .output()
                    .unwrap();
                let text = String::from_utf8_lossy(&dis.stdout);
                assert!(!text.contains("__tls_get_addr"), "{text}");
            }
        }
    }
}

#[test]
fn exported_weak_tls_is_loader_bound_on_x86() {
    let t = TestDir::new();
    for target in ["x86_64-linux-gnu", "i386-linux-gnu"] {
        let obj = compile_target(
            &t,
            target,
            "extern __thread int tv __attribute__((weak)); int *get(void){return &tv;}",
        );
        let list = t.path("tls.list");
        std::fs::write(&list, "{ tv; };").unwrap();
        let dynamic_list = format!("--dynamic-list={}", list.display());
        for flag in ["", "-E", "--export-dynamic-symbol=tv", &dynamic_list] {
            let mut args = vec!["-pie", "-e", "get", "--dynamic-linker=/lib/ld.so"];
            if !flag.is_empty() {
                args.push(flag);
            }
            success(&link(&t, false, "weak-tls", &args, &[&obj]));
            let rels = readelf_stdout(&["-rW"], &t.path("weak-tls"));
            assert_eq!(rels.contains("tv"), !flag.is_empty(), "{target}: {rels}");
        }
    }
}

#[test]
fn dso_referenced_weak_tls_receives_dynamic_binding() {
    let t = TestDir::new();
    for target in ["x86_64-linux-gnu", "i386-linux-gnu"] {
        let obj = compile_target(
            &t,
            target,
            "extern __thread int tv __attribute__((weak)); int *get(void){return &tv;}",
        );
        let library = shared(&t, "ref.so", &obj);
        let main = compile_target(
            &t,
            target,
            "extern __thread int tv __attribute__((weak)), other __attribute__((weak)); int *get(void){return &tv;} int *local(void){return &other;}",
        );
        for output in ["-pie", "-no-pie"] {
            success(&link(
                &t,
                false,
                "weak-dso",
                &[output, "-e", "get", "--dynamic-linker=/lib/ld.so"],
                &[&main, &library],
            ));
            let rels = readelf_stdout(&["-rW"], &t.path("weak-dso"));
            assert!(rels.contains("tv"), "{target}: {rels}");
            assert!(!rels.contains("other"), "{target}: {rels}");
            let symbols = dynsym(&t, "weak-dso");
            assert!(
                symbols.lines().any(|s| s.contains("TLS")
                    && s.contains("WEAK")
                    && s.contains("UND")
                    && s.ends_with(" tv")),
                "{symbols}"
            );
        }
    }
}

#[test]
fn dso_referenced_weak_tls_binds_to_preload_at_runtime() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let reader = t.obj("reader.s", ".text\n.globl lread\n.type lread,@function\nlread: mov tv@gottpoff(%rip),%rax\nmov %fs:(%rax),%eax\nret\n.weak tv\n.type tv,@tls_object\n", &[]);
    let library = shared(&t, "reader.so", &reader);
    let definition = t.obj("definition.s", ".section .tdata,\"awT\",@progbits\n.globl tv\n.type tv,@tls_object\n.size tv,4\ntv: .long 77\n", &[]);
    let preload = shared(&t, "definition.so", &definition);
    let main = t.obj("main.s", ".text\n.globl _start\n_start: mov tv@gottpoff(%rip),%rax\nmov %fs:(%rax),%edi\ncall lread@PLT\ncmp $77,%eax\njne 1f\ncmp $77,%edi\njne 1f\nxor %edi,%edi\njmp 2f\n1: mov $1,%edi\n2: mov $60,%eax\nsyscall\n.weak tv\n.type tv,@tls_object\n", &[]);
    for output in ["-pie", "-no-pie"] {
        success(&link(
            &t,
            false,
            "runtime",
            &[output, "--dynamic-linker=/lib64/ld-linux-x86-64.so.2"],
            &[&main, &library],
        ));
        let ran = Command::new(t.path("runtime"))
            .env("LD_PRELOAD", &preload)
            .output()
            .unwrap();
        assert!(ran.status.success(), "{ran:?}");
    }
}

#[test]
fn aarch64_gnu_weak_tls_keeps_descriptor() {
    let t = TestDir::new();
    for weak in [true, false] {
        let source = if weak {
            "extern __thread int tv __attribute__((weak)); int *get(void){return &tv;}"
        } else {
            "__thread int tv=3; int *get(void){return &tv;}"
        };
        let obj = compile_target(&t, "aarch64-linux-gnu", source);
        for lld in [false, true] {
            success(&link(
                &t,
                lld,
                "desc",
                &["-pie", "-e", "get", "--dynamic-linker=/lib/ld.so"],
                &[&obj],
            ));
            let rels = readelf_stdout(&["-rW"], &t.path("desc"));
            assert_eq!(rels.contains("R_AARCH64_TLSDESC"), weak && !lld, "{rels}");
        }
    }
}

#[test]
fn riscv_got_exports_cover_tls_protected_and_script_definitions() {
    let t = TestDir::new();
    let obj = compile_target(
        &t,
        "riscv64-linux-gnu",
        "void *__tls_get_addr(void *p){return p;} __thread int tv=7; __attribute__((tls_model(\"initial-exec\"))) __thread int ie=8; __attribute__((visibility(\"protected\"))) int gv=3; extern int al; int *get(void){int *p; __asm__(\"la %0, gv\":\"=r\"(p));return p;} int *alias(void){return &al;} int tls(void){return tv+ie;}",
    );
    let script = t.path("alias.lds");
    for alias in ["--defsym=al=gv", "al = gv;", "PROVIDE(al = gv);"] {
        let flag = if alias.starts_with("--") {
            alias.to_owned()
        } else {
            std::fs::write(&script, alias).unwrap();
            script.to_str().unwrap().to_owned()
        };
        success(&link(
            &t,
            false,
            "exports",
            &["-pie", "-e", "get", "--dynamic-linker=/lib/ld.so", &flag],
            &[&obj],
        ));
        let syms = dynsym(&t, "exports");
        for name in ["tv", "ie", "gv", "al"] {
            assert!(
                syms.lines()
                    .any(|l| l.split_whitespace().last() == Some(name)),
                "{alias} {name}: {syms}"
            );
        }
    }
}

#[test]
fn riscv_got_exports_survive_as_needed_and_exclude_ifunc() {
    let t = TestDir::new();
    let libobj = compile_target(&t, "riscv64-linux-gnu", "int gv; int use(void){return gv;}");
    let lib = shared(&t, "unused.so", &libobj);
    let obj = compile_target(
        &t,
        "riscv64-linux-gnu",
        "int gv=5; static int impl(void){return 1;} static void *res(void){return impl;} int fun(void) __attribute__((ifunc(\"res\"))); int *get(void){return &gv;} void *fn(void){return fun;}",
    );
    for export in [false, true] {
        let mut args = vec![
            "-pie",
            "-e",
            "get",
            "--dynamic-linker=/lib/ld.so",
            "--as-needed",
        ];
        if export {
            args.push("-E");
        }
        success(&link(&t, false, "got", &args, &[&obj, &lib]));
        let syms = dynsym(&t, "got");
        assert!(
            syms.lines()
                .any(|l| l.split_whitespace().last() == Some("gv")),
            "{syms}"
        );
        assert_eq!(
            syms.lines()
                .any(|l| l.split_whitespace().last() == Some("fun")),
            export,
            "{syms}"
        );
        let dynamic = readelf_stdout(&["-dW"], &t.path("got"));
        assert!(!dynamic.contains("unused.so"), "{dynamic}");
    }
}

#[test]
fn x86_static_exported_tls_and_preloaded_exported_weak_tls_run() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let driver = t.path("driver");
    std::fs::create_dir(&driver).unwrap();
    std::os::unix::fs::symlink(bald_executable(), driver.join("ld")).unwrap();
    let provider = t.obj("provider.c", "__thread int tv=42;", &["-fPIC"]);
    let library = shared(&t, "provider.so", &provider);
    for weak in [false, true] {
        let main = t.obj("main.c", if weak {
            "extern int *get(void); int main(void){return *get()!=42;}"
        } else {
            "__thread int tv=9; extern int *get(void); int main(void){return *get()!=9 || get()!=&tv;}"
        }, &["-O2"]);
        for dialect in [
            "-ftls-model=initial-exec",
            "-ftls-model=global-dynamic",
            "-mtls-dialect=gnu2",
        ] {
            let getter = t.obj(
                "getter.c",
                if weak {
                    "extern __thread int tv __attribute__((weak)); int *get(void){return &tv;}"
                } else {
                    "extern __thread int tv; int *get(void){return &tv;}"
                },
                &["-O2", "-fPIC", dialect],
            );
            let out = Command::new("cc")
                .arg(format!("-B{}", driver.display()))
                .args([
                    "-Wl,--no-fork",
                    "-Wl,-E",
                    if weak { "-pie" } else { "-static" },
                ])
                .arg(&main)
                .arg(&getter)
                .arg("-o")
                .arg(t.path("run"))
                .output()
                .unwrap();
            success(&out);
            let mut cmd = Command::new(t.path("run"));
            if weak {
                cmd.env("LD_PRELOAD", &library);
            }
            let result = cmd.output().unwrap();
            assert!(result.status.success(), "weak={weak} {dialect}: {result:?}");
        }
    }
}

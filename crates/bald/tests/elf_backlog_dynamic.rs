#![cfg(not(windows))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::Command;

fn link(t: &TestDir, name: &str, objects: &[&Path], flags: &[&str]) -> std::path::PathBuf {
    let path = t.path(name);
    let out = Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "--threads=2"])
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    path
}
fn script(t: &TestDir, name: &str, text: &str) -> String {
    std::fs::write(t.path(name), text).unwrap();
    format!("--version-script={}", t.path(name).display())
}

#[test]
fn forced_dso_roots_follow_gc_and_as_needed_selection() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let a = t.obj("a.s", ".globl foo\n.type foo,@function\nfoo: ret\n", &[]);
    let v = script(&t, "a.map", "VA { global: foo; local: *; };");
    let lib = link(&t, "libA.so", &[&a], &["-shared", "-soname", "libA.so", &v]);
    let main = t.obj("main.s", ".globl _start\n_start: ret\n", &[]);
    for kind in ["-shared", "-pie", "-no-pie"] {
        for gc in [false, true] {
            for root in ["--undefined=foo", "--require-defined=foo"] {
                let mut flags = vec![kind, root];
                if gc {
                    flags.push("--gc-sections");
                }
                let out = link(&t, "out", &[&main, &lib], &flags);
                let syms = readelf_stdout(&["--dyn-syms", "-W"], &out);
                assert!(syms.contains("foo@VA"), "{syms}");
            }
        }
    }
    for gc in [false, true] {
        let mut flags = vec!["-shared", "--as-needed", "-u", "foo"];
        if gc {
            flags.push("--gc-sections");
        }
        let out = link(&t, "dropped", &[&main, &lib], &flags);
        let syms = readelf_stdout(&["--dyn-syms", "-W"], &out);
        assert!(!syms.contains(" foo"), "{syms}");
    }
}

#[test]
fn earlier_script_scoped_plain_definition_stays_separate() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let v = script(&t, "v.map", "VE { global: get; local: *; }; V {};");
    for weak in [false, true] {
        let plain = t.obj(
            "plain.s",
            &format!(
                ".data\n.{} foo\nfoo: .long 10\n",
                if weak { "weak" } else { "globl" }
            ),
            &[],
        );
        let versioned = t.obj(
            "versioned.s",
            ".data\n.globl impl\nimpl: .long 12\n.symver impl,foo@@V\n",
            &[],
        );
        let out = link(&t, "out", &[&plain, &versioned], &["-shared", &v]);
        let syms = readelf_stdout(&["--dyn-syms", "-W"], &out);
        assert!(syms.contains("foo@@V"), "{syms}");
        let entry = t.obj("entry.s", ".globl _start\n_start: mov foo(%rip),%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
        let executable = link(&t, "exe", &[&entry, &plain, &versioned], &["-static", &v]);
        assert_eq!(Command::new(executable).status().unwrap().code(), Some(10));
    }
}

#[test]
fn dso_references_override_export_dynamic_symver_local_filter() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let a = t.obj("a.s", ".globl call_foo\ncall_foo: jmp foo@PLT\n", &[]);
    let lib = link(&t, "libA.so", &[&a], &["-shared"]);
    let main = t.obj(
        "main.s",
        ".globl _start,impl\n_start: ret\nimpl: ret\n.symver impl,foo@@V\n",
        &[],
    );
    let v = script(&t, "v.map", "VE { global: _start; local: *; }; V {};");
    let out = link(&t, "out", &[&main, &lib], &["-pie", "-E", &v]);
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &out);
    assert!(syms.contains("foo@@V"), "{syms}");
}

#[test]
fn script_override_preserves_positional_as_needed_demand() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let a = t.obj("a.s", ".data\n.globl foo\nfoo: .quad 5\n", &[]);
    let lib = link(&t, "libA.so", &[&a], &["-shared", "-soname", "libA.so"]);
    let main = t.obj(
        "main.s",
        ".globl _start\n_start: mov foo(%rip),%eax\nret\n",
        &[],
    );
    for assignment in ["foo = 2;", "PROVIDE(foo = 2);"] {
        std::fs::write(t.path("override.ld"), assignment).unwrap();
        let script = t.path("override.ld");
        let out = link(&t, "out", &[&main, &lib, &script], &["--as-needed"]);
        let tags = readelf_stdout(&["-dW"], &out);
        assert!(tags.contains("libA.so"), "{tags}");
    }
    let out = link(
        &t,
        "out",
        &[&main, &lib],
        &["--as-needed", "--defsym=foo=2"],
    );
    assert!(readelf_stdout(&["-dW"], &out).contains("libA.so"));
}

#[test]
fn empty_bss_location_symbols_keep_section_identity() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.s",
        ".globl _start\n_start: ret\n.section .rodata,\"a\"\n.long 1\n",
        &[],
    );
    let out = link(&t, "out", &[&main], &["-pie", "-E"]);
    for table in ["--dyn-syms", "--syms"] {
        let syms = readelf_stdout(&[table, "-W"], &out);
        let line = syms
            .lines()
            .find(|line| line.ends_with(" __bss_start"))
            .unwrap();
        assert!(!line.contains(" ABS "), "{line}");
    }
}

#[test]
fn indirect_providers_do_not_impose_version_requirements() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let c = t.obj(
        "c.s",
        ".globl opt,cfun\n.type opt,@function\nopt: ret\ncfun: ret\n",
        &[],
    );
    let v = script(&t, "c.map", "VC { global: opt; cfun; local: *; };");
    let c = link(&t, "libC.so", &[&c], &["-shared", "-soname", "libC.so", &v]);
    let b = t.obj("b.s", ".globl bfun\nbfun: jmp cfun@PLT\n", &[]);
    let b = link(&t, "libB.so", &[&b, &c], &["-shared", "-soname", "libB.so"]);
    let main = t.obj(
        "main.s",
        ".weak opt\n.globl _start\n_start: call bfun@PLT\ncall opt@PLT\nret\n",
        &[],
    );
    let search = format!("-rpath-link={}", c.parent().unwrap().display());
    let out = link(&t, "out", &[&main, &b], &["-pie", &search]);
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &out);
    assert!(syms.lines().any(|line| line.ends_with(" opt")), "{syms}");
    assert!(!readelf_stdout(&["-V"], &out).contains("File: libC.so"));
}

#[test]
fn undefined_tls_export_is_below_gnu_hash_symoffset() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.s", ".weak optional_tls\n.type optional_tls,@tls_object\n.globl _start\n_start: mov optional_tls@gottpoff(%rip),%rax\nret\n", &[]);
    for export in ["-E", "--export-dynamic-symbol=optional_tls"] {
        let out = link(
            &t,
            "out",
            &[&main],
            &[
                "-pie",
                export,
                "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
            ],
        );
        let syms = readelf_stdout(&["--dyn-syms", "-W"], &out);
        let line = syms
            .lines()
            .find(|line| line.ends_with(" optional_tls"))
            .unwrap();
        let index: u32 = line
            .split_whitespace()
            .next()
            .unwrap()
            .trim_end_matches(':')
            .parse()
            .unwrap();
        let hash = readelf_stdout(&["-x", ".gnu.hash"], &out);
        let words: Vec<_> = hash
            .lines()
            .find(|line| line.trim_start().starts_with("0x"))
            .unwrap()
            .split_whitespace()
            .collect();
        let symoffset = u32::from_str_radix(words[2], 16).unwrap().swap_bytes();
        assert!(index < symoffset, "{syms}\n{hash}");
    }
}

#[test]
fn target_default_end_aliases_keep_section_identity_without_bss() {
    if Command::new("llvm-mc").arg("--version").output().is_err() {
        return;
    }
    let t = TestDir::new();
    for (arch, names) in [
        ("aarch64", &["__bss_end__", "_bss_end__", "__end__"][..]),
        ("riscv64", &["__BSS_END__"][..]),
    ] {
        std::fs::write(
            t.path("a.s"),
            ".globl _start\n_start: nop\n.data\n.long 3\n",
        )
        .unwrap();
        let object = t.path("a.o");
        let status = Command::new("llvm-mc")
            .args(["-triple", arch, "-filetype=obj"])
            .arg(t.path("a.s"))
            .arg("-o")
            .arg(&object)
            .status()
            .unwrap();
        assert!(status.success());
        let out = link(&t, "out", &[&object], &["-pie", "-E"]);
        for table in ["--dyn-syms", "--syms"] {
            let syms = readelf_stdout(&[table, "-W"], &out);
            for name in names {
                let line = syms
                    .lines()
                    .find(|line| line.split_whitespace().last() == Some(name))
                    .unwrap();
                assert!(!line.contains(" ABS "), "{arch}: {line}");
            }
        }
    }
}

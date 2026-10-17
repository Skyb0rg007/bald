//! Folding must compare relocation values, including symbol metadata and binding.
#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_elf::elf_cache::sym_addrs;
use bald_test_support_elf::elf_harness::x86_64_host;
use std::process::Command;

const START: &str = ".text\n.globl _start\n_start: call f; mov %eax,%ebx; call g; sub %ebx,%eax; mov %eax,%edi; mov $60,%eax; syscall\n";

#[test]
fn size_relocations_compare_definition_sizes_instead_of_addresses() {
    if !x86_64_host() {
        return;
    }
    for instruction in ["mov", "movabs"] {
        let register = if instruction == "mov" { "%eax" } else { "%rax" };
        for globals in [false, true] {
            for separate in [false, true] {
                let mut t = TestDir::new();
                let declarations = if globals { ".globl a,b\n" } else { "" };
                let second = if separate {
                    ".section .text.b,\"ax\",@progbits\n"
                } else {
                    ""
                };
                let first = if separate { "nop; ret" } else { "" };
                let source = format!(
                    "{START}.section .text.f,\"ax\",@progbits\n.globl f\nf: {instruction} $a@SIZE,{register}; ret\n\
                     .section .text.g,\"ax\",@progbits\n.globl g\ng: {instruction} $b@SIZE,{register}; ret\n\
                     .section .text.a,\"ax\",@progbits\n{declarations}.type a,@function\n.type b,@function\n\
                     a: {first}\n{second}b: nop; ret\n.size a,1\n.size b,2\n"
                );
                t.compile("sizes.s", &source, &[]);
                for mode in ["--icf=none", "--icf=all"] {
                    let exe = t.link_ok(&["--no-fork", mode, "--emit-relocs"]);
                    assert_eq!(
                        run(&exe).status.code(),
                        Some(1),
                        "{instruction}, global={globals}, separate={separate}, {mode}"
                    );
                }
                // Equal size values can still fold, even for distinct definitions.
                t.objects.clear();
                t.compile("sizes.s", &source.replace(".size b,2", ".size b,1"), &[]);
                let exe = t.link_ok(&["--no-fork", "--icf=all", "--emit-relocs"]);
                let addresses = sym_addrs(&exe, &["f", "g"]);
                assert_eq!(addresses[0], addresses[1]);
                assert_eq!(run(&exe).status.code(), Some(0));
            }
        }
    }
}

const LIBRARY: &str = r#"
.section .text.foo,"ax",@progbits
.globl foo
.type foo,@function
foo: mov $1,%eax; ret
.section .text.bar,"ax",@progbits
.globl bar
.type bar,@function
bar: mov $1,%eax; ret
.section .text.f,"ax",@progbits
.globl f
.type f,@function
f: jmp foo@PLT
.section .text.g,"ax",@progbits
.globl g
.type g,@function
g: jmp bar@PLT
.section .note.GNU-stack,"",@progbits
"#;

#[test]
fn retained_candidates_observe_current_dynamic_binding_policy() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("library.s", LIBRARY, &[]);
    let output = t.path("libwrappers.so");
    let cache = t.path("cache");
    let link = |fresh| {
        let mut command = Command::new(bald_executable());
        command
            .current_dir(t.dir.path())
            .args([
                "--no-fork",
                "--stats",
                "--incremental",
                "-shared",
                "--icf=all",
                "-Bsymbolic",
                "--dynamic-list=dynamic.list",
                "-o",
            ])
            .arg(&output)
            .args(&t.objects);
        if fresh {
            command.env("BALD_CACHE", "0");
        } else {
            command.env("BALD_CACHE", &cache);
        }
        output_ok(&mut command, "link retained shared wrappers")
    };
    for (index, (symbol, folded)) in [
        ("unused", true),
        ("foo", false),
        ("bar", false),
        ("unused", true),
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(t.path("dynamic.list"), format!("{{ {symbol}; }};")).unwrap();
        let linked = link(false);
        if index > 0 {
            assert!(
                String::from_utf8_lossy(&linked.stderr).contains("incremental icf-candidates:")
            );
        }
        let addresses = sym_addrs(&output, &["f", "g"]);
        assert_eq!(addresses[0] == addresses[1], folded, "{symbol}");
        let retained = std::fs::read(&output).unwrap();
        link(true);
        assert!(
            retained == std::fs::read(&output).unwrap(),
            "{symbol}: retained candidates differ from fresh linking"
        );
    }
}

#[test]
fn shared_wrappers_keep_independently_interposable_targets() {
    if !x86_64_host() {
        return;
    }
    for (visibility, extra, expected, folded) in [
        ("", vec![], 1, false),
        ("", vec!["-Bsymbolic"], 0, true),
        ("", vec!["-Bsymbolic-functions"], 0, true),
        ("", vec!["--version-script=local.map"], 0, true),
        (
            "",
            vec!["-Bsymbolic", "--dynamic-list=dynamic.list"],
            255,
            false,
        ),
        (".protected foo,bar\n", vec![], 0, true),
        (".hidden foo,bar\n", vec![], 0, true),
        ("", vec!["-Bsymbolic-non-weak"], 0, true),
        (".weak foo,bar\n", vec!["-Bsymbolic-non-weak"], 1, false),
    ] {
        let mut t = TestDir::new();
        t.compile("library.s", &format!("{LIBRARY}{visibility}"), &[]);
        std::fs::write(t.path("local.map"), "{ global: f; g; local: *; };").unwrap();
        std::fs::write(t.path("dynamic.list"), "{ foo; };").unwrap();
        let lib = t.path("libwrappers.so");
        output_ok(
            Command::new(bald_executable())
                .current_dir(t.dir.path())
                .args(["--no-fork", "-shared", "--icf=all", "-o"])
                .arg(&lib)
                .args(&extra)
                .args(&t.objects),
            "link shared wrappers",
        );
        let addresses = sym_addrs(&lib, &["f", "g"]);
        assert_eq!(addresses[0] == addresses[1], folded, "{extra:?}");
        let main = t.path("main.c");
        std::fs::write(&main, "int foo(void){return 2;} int bar(void){return 3;} int f(void),g(void); int main(void){return g()-f();}").unwrap();
        let exe = t.path("main");
        output_ok(
            Command::new("cc")
                .arg(&main)
                .arg(&lib)
                .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
                .arg("-o")
                .arg(&exe),
            "link overriding executable",
        );
        assert_eq!(run(&exe).status.code(), Some(expected), "{extra:?}");
    }
}

#[test]
fn shared_size_relocations_keep_loader_bound_symbol_identities() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "library.s",
        r#"
.data
.globl foo,bar
.type foo,@object
.type bar,@object
foo:
bar: .space 2
.size foo,1
.size bar,2
.section .data.rel.ro.f,"aw",@progbits
.Lf_size: .long foo@SIZE
.section .data.rel.ro.g,"aw",@progbits
.Lg_size: .long bar@SIZE
.section .text.f,"ax",@progbits
.globl f
.type f,@function
f: mov .Lf_size(%rip),%eax; ret
.section .text.g,"ax",@progbits
.globl g
.type g,@function
g: mov .Lg_size(%rip),%eax; ret
.section .note.GNU-stack,"",@progbits
"#,
        &[],
    );
    let lib = t.path("libsizes.so");
    output_ok(
        Command::new(bald_executable())
            .args([
                "--no-fork",
                "-shared",
                "--icf=all",
                "--ignore-data-address-equality",
                "-o",
            ])
            .arg(&lib)
            .args(&t.objects),
        "link shared sizes",
    );
    let main = t.path("main.c");
    std::fs::write(
        &main,
        "char foo[4],bar[8]; int f(void),g(void); int main(void){return g()-f();}",
    )
    .unwrap();
    let exe = t.path("main");
    output_ok(
        Command::new("cc")
            .arg(&main)
            .arg(&lib)
            .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
            .arg("-o")
            .arg(&exe),
        "link sized overrides",
    );
    assert_eq!(run(&exe).status.code(), Some(4));
}

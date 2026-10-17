//! Indirection can give aliases of the same input address different values.
#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{read_at_va, sym_addr};
use bald_test_support_dynamic::driver::with_bald;
use std::process::Command;

#[test]
fn ifunc_calls_do_not_fold_with_calls_to_their_resolver() {
    if !elf_x86_64_host() {
        return;
    }
    for local in [false, true] {
        let mut t = TestDir::new();
        let source = format!(
            r#"
.section .text.f,"ax",@progbits
.globl f
f: jmp indirect
.section .text.g,"ax",@progbits
.globl g
g: jmp resolver
.section .text.h,"ax",@progbits
.globl h
h: jmp indirect
.data
.globl probes
probes: .quad f,g,h
.section .note.GNU-stack,"",@progbits
.section .text.resolve,"ax",@progbits
{}
.type indirect,@gnu_indirect_function
.type resolver,@function
indirect:
resolver:
 lea implementation(%rip),%rax
 ret
.section .text.implementation,"ax",@progbits
implementation:
 mov $42,%eax
 ret
.section .note.GNU-stack,"",@progbits
"#,
            if local {
                ""
            } else {
                ".globl resolver,indirect"
            }
        );
        let mut objects = vec!["functions.o"];
        if local {
            t.compile("functions.s", &source, &[]);
        } else {
            // The wrappers' undefined NOTYPE references must also observe
            // the resolved definition's IFUNC type in another object.
            let (wrappers, definition) = source.split_once(".section .text.resolve").unwrap();
            t.compile("functions.s", wrappers, &[]);
            t.compile(
                "definition.s",
                &format!(".section .text.resolve{definition}"),
                &[],
            );
            objects.push("definition.o");
        }
        for revision in [1, 2] {
            t.compile("main.c", &format!(
                "#include <stdint.h>\nextern uintptr_t f(void),g(void),h(void);\n\
                 int revision={revision};\nint main(void){{return f()!=42 || g()==42 || h()!=42;}}\n"
            ), &[]);
            for (tag, flags) in [("plain", "--icf=none"), ("folded", "--icf=all")] {
                if revision == 2 {
                    // Retain parsed/derived caches while requiring a full write.
                    std::fs::remove_file(t.path(tag)).unwrap();
                }
                let out = output_ok(
                    with_bald("cc", &t)
                        .current_dir(t.dir.path())
                        .args(["-no-pie", "-o", tag, "main.o"])
                        .args(&objects)
                        .arg(format!("-Wl,{flags},--incremental,--stats"))
                        .env("BALD_CACHE", t.path(&format!("cache-{tag}"))),
                    "link IFUNC regression",
                );
                let image = t.path(tag);
                assert_eq!(run(&image).status.code(), Some(0), "{tag}, local={local}");
                let pointers = read_at_va(&image, sym_addr(&image, "probes"), 24);
                assert_ne!(&pointers[..8], &pointers[8..16]);
                assert_eq!(pointers[..8] == pointers[16..24], tag == "folded");
                if tag == "folded" && revision == 2 {
                    let stats = String::from_utf8_lossy(&out.stderr);
                    assert!(
                        stats.lines().any(|line| line
                            .strip_prefix("bald: incremental icf-candidates: reused ")
                            .and_then(|rest| rest.split_whitespace().next())
                            .and_then(|count| count.parse::<usize>().ok())
                            .is_some_and(|count| count >= 3)),
                        "{stats}"
                    );
                }
            }
        }
    }
}

#[test]
fn got_slot_addends_are_not_offsets_into_the_pointee() {
    check_got("b: .quad 2", "lea a@GOTPCREL+8(%rip),%rax");
}

#[test]
fn got_slot_addresses_keep_aliases_distinct() {
    check_got(".set b,a", "lea a@GOTPCREL(%rip),%rax");
}

#[test]
fn indirect_tail_calls_to_folded_functions_still_fold() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "tail.s",
        r#"
.text
.globl _start
_start:
 call f
 sub $42,%eax
 mov %eax,%edi
 mov $60,%eax
 syscall
.section .text.f,"ax",@progbits
.globl f
f: jmp *a@GOTPCREL(%rip)
.section .text.g,"ax",@progbits
.globl g
g: jmp *b@GOTPCREL(%rip)
.section .text.a,"ax",@progbits
.globl a
a: mov $42,%eax
 ret
.section .text.b,"ax",@progbits
.globl b
b: mov $42,%eax
 ret
.data
.globl probes
probes: .quad f,g
.section .note.GNU-stack,"",@progbits
"#,
        &[],
    );
    let image = t.link_ok(&["--no-fork", "--icf=all"]);
    assert_eq!(run(&image).status.code(), Some(0));
    let pointers = read_at_va(&image, sym_addr(&image, "probes"), 16);
    assert_eq!(pointers[..8], pointers[8..]);
}

fn check_got(b: &str, f: &str) {
    if !elf_x86_64_host() {
        return;
    }
    for local in [false, true] {
        let mut t = TestDir::new();
        let source = format!(
            r#"
.text
.globl _start
_start:
 lea a@GOTPCREL(%rip),%rsi
 lea c@GOTPCREL(%rip),%rdi
 call f
 mov %rax,%rbx
 call g
 cmp %rbx,%rax
 setne %dil
 movzbl %dil,%edi
 mov $60,%eax
 syscall
.section .text.f,"ax",@progbits
.globl f
f: {f}
 ret
.section .text.g,"ax",@progbits
.globl g
g: lea b@GOTPCREL(%rip),%rax
 ret
.section .text.h,"ax",@progbits
.globl h
h: {f}
 ret
.data
{}
a: .quad 1
{b}
c: .quad 3
.globl probes
probes: .quad f,g,h
.section .note.GNU-stack,"",@progbits
"#,
            if local { "" } else { ".globl a,c,b" }
        );
        for revision in [1, 2] {
            t.objects.clear();
            let object = t.compile("got.s", &format!("{source}.quad {revision}\n"), &[]);
            for mode in ["none", "all"] {
                let image = t.path(mode);
                if revision == 2 {
                    std::fs::remove_file(&image).unwrap();
                }
                output_ok(
                    Command::new(bald_executable())
                        .args(["--no-fork", "--threads=2", "--incremental", "--stats"])
                        .arg(format!("--icf={mode}"))
                        .arg(&object)
                        .arg("-o")
                        .arg(&image)
                        .env("BALD_CACHE", t.path(&format!("cache-{mode}"))),
                    "link GOT identity regression",
                );
                assert_eq!(run(&image).status.code(), Some(1), "{mode}, local={local}");
                let address = sym_addr(&image, "probes");
                let values = read_at_va(&image, address, 24);
                assert_ne!(&values[..8], &values[8..16], "distinct slot users folded");
                assert_eq!(
                    values[..8] == values[16..24],
                    mode == "all",
                    "true clones must still fold"
                );
            }
        }
    }
}

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::process::Command;

const LEAVES: &str = r#"
.altmacro
.macro leaf n
.section .text.leaf\n,"ax",@progbits
.globl leaf\n
.type leaf\n,@function
leaf\n:
.cfi_startproc
ret
.cfi_endproc
.size leaf\n,.-leaf\n
.endm
.rept 32768
leaf %number
.set number,number+1
.endr
"#;

const SIGNAL: &str = r#"
.section .text.signal_leaf,"ax",@progbits
.globl signal_leaf
.type signal_leaf,@function
signal_leaf:
.cfi_startproc
.cfi_signal_frame
ret
.cfi_endproc
.size signal_leaf,.-signal_leaf
"#;

const PERSONALITIES: &str = r#"
.macro personality name,value
.section .text.\name,"ax",@progbits
.globl \name
.type \name,@function
\name:
.cfi_startproc
mov $\value,%eax
ret
.cfi_endproc
.size \name,.-\name
.endm
personality personality_a,1
personality personality_b,2

.macro client name,personality
.section .text.\name,"ax",@progbits
.globl \name
.type \name,@function
\name:
.cfi_startproc
.cfi_personality 0x1b,\personality
mov $7,%eax
ret
.cfi_endproc
.size \name,.-\name
.endm
client client_a,personality_a
client client_b,personality_b
"#;

const START: &str = r#"
.section .text._start,"ax",@progbits
.globl _start
_start:
lea leaf0(%rip),%rax
lea leaf65535(%rip),%rbx
cmp %rax,%rbx
jne bad
lea signal_leaf(%rip),%rbx
cmp %rax,%rbx
je bad
lea client_a(%rip),%rax
lea client_b(%rip),%rbx
cmp %rax,%rbx
je bad
call client_a
cmp $7,%eax
jne bad
call client_b
cmp $7,%eax
jne bad
xor %edi,%edi
jmp done
bad:
mov $1,%edi
done:
mov $60,%eax
syscall
"#;

#[test]
fn large_cross_file_plain_cies_preserve_signal_and_personality_distinctions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", &format!(".set number,0\n{LEAVES}{SIGNAL}"), &[]);
    t.compile(
        "b.s",
        &format!(".set number,32768\n{LEAVES}{PERSONALITIES}{START}"),
        &[],
    );
    let image = t.link_ok(&["--no-fork", "--icf=all"]);
    let result = output_ok(&mut Command::new(image), "run CIE identity fixture");
    assert!(result.stdout.is_empty());
    let cached = t.path("cached");
    let mut original = None;
    for round in 0..2 {
        let linked = output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", t.path("cache"))
                .args(["--no-fork", "--icf=all", "--incremental", "--stats", "-o"])
                .arg(&cached)
                .args(&t.objects),
            "cache CIE fixture",
        );
        let bytes = std::fs::read(&cached).unwrap();
        if let Some(original) = &original {
            assert_eq!(&bytes, original, "cached CIE identities changed the image");
            let stats = String::from_utf8_lossy(&linked.stderr);
            assert!(
                stats.contains("incremental icf-candidates: reused"),
                "{stats}"
            );
        } else {
            original = Some(bytes);
        }
        output_ok(&mut Command::new(&cached), "run cached CIE fixture");
        if round == 0 {
            std::fs::remove_file(&cached).unwrap();
        }
    }
}

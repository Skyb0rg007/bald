//! Unique large sections must remain distinct targets of foldable callers.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::{read_at_va, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld};
use std::process::Command;

#[test]
fn unique_callees_survive_large_icf_pruning_and_callers_keep_exact_identity() {
    let mut t = TestDir::new();
    let mut source = String::from(
        r#"
.section .text.start,"ax",@progbits
.globl _start
_start:
 call f
 cmp $42,%eax
 jne .Lfail
 call g
 cmp $43,%eax
 jne .Lfail
 call h
 cmp $42,%eax
 jne .Lfail
 call plus
 cmp $43,%eax
 jne .Lfail
 call minus
 cmp $41,%eax
 jne .Lfail
 call plus_twin
 cmp $43,%eax
 jne .Lfail
 xor %edi,%edi
 jmp .Lexit
.Lfail: mov $1,%edi
.Lexit: mov $60,%eax
 syscall
"#,
    );
    for (name, target) in [("f", "q1"), ("g", "q2"), ("h", "q1")] {
        source.push_str(&format!(".section .text.{name},\"ax\",@progbits\n.globl {name}\n{name}: call {target}\nret\n.fill 58,1,0x90\n"));
    }
    for (name, value) in [("q1", 42), ("q2", 43)] {
        source.push_str(&format!(".section .text.{name},\"ax\",@progbits\n.globl {name}\n{name}: mov ${value},%eax\nret\n.fill 58,1,0x90\n"));
    }
    // These spans have identical sampled ends but differ in their middle.
    // All three survive the coarse filter; exact comparison must separate
    // the decrement and fold only the two increments.
    for (name, instruction) in [("plus", "inc"), ("minus", "dec"), ("plus_twin", "inc")] {
        source.push_str(&format!(".section .text.{name},\"ax\",@progbits\n.globl {name}\n{name}: mov $42,%eax\n.fill 27,1,0x90\n{instruction} %eax\n.fill 31,1,0x90\nret\n"));
    }
    // The real production threshold is exercised; no test-only policy exists.
    for i in 0..65_536 {
        source.push_str(&format!(
            ".section .text.unique{i},\"ax\",@progbits\n.byte 0xc3\n.long {i}\n.fill 59,1,0x90\n"
        ));
    }
    source.push_str(".data\n.globl probes\nprobes: .quad f,g,h,q1,q2,plus,minus,plus_twin\n.section .note.GNU-stack,\"\",@progbits\n");
    let object = t.compile("large.s", &source, &[]);
    for (name, mut command, folding) in [
        ("plain", Command::new(bald_executable()), false),
        ("folded", Command::new(bald_executable()), true),
        ("reference", reference_lld(Flavor::LdLld), true),
    ] {
        let image = t.path(name);
        command
            .args(["--threads=4", "--build-id=none", "-e", "_start"])
            .arg(if folding { "--icf=all" } else { "--icf=none" })
            .arg(&object)
            .arg("-o")
            .arg(&image)
            .env("BALD_CACHE", "off");
        if name != "reference" {
            command.arg("--no-fork");
        }
        output_ok(&mut command, "link large ICF prefilter regression");
        assert_eq!(run(&image).status.code(), Some(0), "{name}");
        let pointers = read_at_va(&image, sym_addr(&image, "probes"), 64);
        let pointers: Vec<_> = pointers
            .as_chunks::<8>()
            .0
            .iter()
            .map(|bytes| u64::from_le_bytes(*bytes))
            .collect();
        assert_ne!(pointers[0], pointers[1], "distinct unique callees: {name}");
        assert_ne!(pointers[3], pointers[4], "unique functions: {name}");
        assert_ne!(pointers[5], pointers[6], "sample collision: {name}");
        assert_eq!(pointers[5] == pointers[7], folding, "sampled twins: {name}");
        assert_eq!(
            pointers[0] == pointers[2],
            folding,
            "equivalent callers: {name}"
        );
    }
}

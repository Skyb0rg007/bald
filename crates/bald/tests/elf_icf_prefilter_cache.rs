//! Crossing the prefilter threshold must not mix cached hash algorithms.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{read_at_va, sym_addr};
use bald_test_support_base::fs::make_file_link;
use std::process::Command;

#[test]
fn cached_candidates_keep_folding_when_the_prefilter_switches_on_and_off() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let small = t.obj("small.s", ".text\n.globl _start\n_start: call f\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .text.f,\"ax\",@progbits\n.globl f\nf:.cfi_startproc\nmov $42,%eax\nret\n.fill 58,1,0x90\n.cfi_endproc\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let mut source = String::from(
        ".section .text.h,\"ax\",@progbits\n.globl h\nh:.cfi_startproc\nmov $42,%eax\nret\n.fill 58,1,0x90\n.cfi_endproc\n.section .text.d,\"ax\",@progbits\n.globl d\nd:.cfi_startproc\n.cfi_def_cfa_offset 16\nmov $42,%eax\nret\n.fill 58,1,0x90\n.cfi_endproc\n",
    );
    for i in 0..65_536 {
        source
            .push_str(&format!(".section .text.unique{i},\"ax\",@progbits\n.byte 0xc3\n.long {i}\n.fill 59,1,0x90\n"));
    }
    source.push_str(".data\n.globl probes\nprobes:.quad f,h,d\n.section .note.GNU-stack,\"\",@progbits\n");
    let large = t.obj("large.s", &source, &[]);
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for (flavor, linker) in [bald_executable(), lld].into_iter().enumerate() {
        for threads in ["--threads=1", "--threads=4"] {
            let cache = t.path(&format!("cache-{flavor}-{threads}"));
            for (step, expanded) in [false, true, true, false, true].into_iter().enumerate() {
                let mut expected = None;
                for cached in [true, false] {
                    let image = t.path(if cached { "cached" } else { "scratch" });
                    let mut command = Command::new(&linker);
                    command.args(["--no-fork", "--icf=all", "--build-id=uuid", threads]).arg(&small);
                    if expanded {
                        command.arg(&large);
                    }
                    command.arg("-o").arg(&image);
                    if cached {
                        command.env("BALD_CACHE", &cache);
                    } else {
                        command.env("BALD_CACHE", "off");
                    }
                    output_ok(&mut command, "link ICF prefilter cache transition");
                    assert_eq!(run(&image).status.code(), Some(42));
                    if expanded {
                        let probes = read_at_va(&image, sym_addr(&image, "probes"), 24);
                        let f = u64::from_le_bytes(probes[..8].try_into().unwrap());
                        let h = u64::from_le_bytes(probes[8..16].try_into().unwrap());
                        assert_eq!(f, h, "step={step}, cached={cached}, flavor={flavor}, {threads}");
                        let d = u64::from_le_bytes(probes[16..24].try_into().unwrap());
                        if flavor == 0 {
                            assert_ne!(f, d, "GNU mode keeps different unwind rules distinct");
                        } else {
                            // LLD folds identical code with differing non-LSDA
                            // CFI, including after restoring cached candidates.
                            assert_eq!(f, d, "LLD mode ignores non-LSDA unwind differences");
                        }
                        match expected {
                            None => expected = Some(probes),
                            Some(ref expected) => assert_eq!(&probes, expected),
                        }
                    }
                }
            }
        }
    }
}

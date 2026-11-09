//! Empty partial-link CFI records use the same relocation-aware pruning as final GNU links.
#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::Command;

fn assemble(t: &TestDir, triple: &str, source: &str) -> PathBuf {
    let input = t.path("input.s");
    std::fs::write(&input, source).unwrap();
    let object = t.path("input.o");
    output_ok(
        Command::new("llvm-mc").args(["-filetype=obj", "-triple", triple]).arg(&input).arg("-o").arg(&object),
        "assemble partial CFI fixture",
    );
    object
}
fn link(t: &TestDir, lld: bool, input: &Path, partial: bool, output: &Path) {
    let linker = t.path(if lld { "ld.lld" } else { "ld" });
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    let mut command = Command::new(linker);
    command.env("BALD_CACHE", "0").arg("--no-fork");
    if partial {
        command.arg("-r");
    } else {
        command.args(["-e", "_start", "--eh-frame-hdr"]);
    }
    output_ok(command.arg(input).arg("-o").arg(output), "link partial CFI fixture");
}
fn records(image: &Path, kind: &str) -> usize {
    readelf_stdout(&["--debug-dump=frames"], image).lines().filter(|line| line.contains(kind)).count()
}

#[test]
fn partial_zero_fdes_follow_personality_and_keep_relinkable_cie_offsets() {
    if !available("llvm-mc") {
        return;
    }
    for triple in ["x86_64-linux-gnu", "aarch64-linux-gnu", "sparc64-linux-gnu"] {
        for all_empty in [false, true] {
            let t = TestDir::new();
            let source = format!(
                ".text\n.globl _start\n_start:\n.cfi_startproc\n{}\n.cfi_endproc\n.section .text.zero,\"ax\",@progbits\nzero:\n.cfi_startproc\n.cfi_endproc\nnop\n.section .note.GNU-stack,\"\",@progbits\n",
                if all_empty { "" } else { "nop" }
            );
            let object = assemble(&t, triple, &source);
            for lld in [false, true] {
                let partial = t.path("partial.o");
                link(&t, lld, &object, true, &partial);
                let expected = if lld { 2 } else { usize::from(!all_empty) };
                assert_eq!(records(&partial, " FDE "), expected, "{triple}/{all_empty}/{lld}");
                assert_eq!(records(&partial, " CIE"), usize::from(expected != 0));
                let final_image = t.path("final");
                link(&t, lld, &partial, false, &final_image);
                assert_eq!(records(&final_image, " FDE "), expected, "relinked {triple}/{all_empty}/{lld}");
            }
        }
    }
}

#[test]
fn partial_zero_pruning_preserves_relocation_computed_riscv_ranges() {
    if !available("llvm-mc") {
        return;
    }
    let t = TestDir::new();
    let object = assemble(
        &t,
        "riscv64-linux-gnu",
        ".text\n.globl _start\n_start: ret\n.Lend:\n\
        .section .eh_frame,\"a\",@progbits\n.p2align 3\n.Lcie:\n.long .Lce-.Lcb\n.Lcb:\n.long 0\n\
        .byte 1\n.asciz \"zR\"\n.uleb128 1\n.sleb128 -8\n.byte 1\n.uleb128 1\n.byte 0x1b\n\
        .byte 0x0c,2,0\n.p2align 3\n.Lce:\n.long .Lfe-.Lfb\n.Lfb:\n.long .-.Lcie\n\
        .long _start-.\n.Lrange:\n.long 0\n.reloc .Lrange,R_RISCV_ADD32,.Lend\n\
        .reloc .Lrange,R_RISCV_SUB32,_start\n.uleb128 0\n.p2align 3\n.Lfe:\n",
    );
    let partial = t.path("partial.o");
    link(&t, false, &object, true, &partial);
    assert_eq!(records(&partial, " FDE "), 1);
    let relocs = readelf_stdout(&["-rW"], &partial);
    assert!(relocs.contains("R_RISCV_ADD32") && relocs.contains("R_RISCV_SUB32"));
    let final_image = t.path("final");
    link(&t, false, &partial, false, &final_image);
    assert_eq!(records(&final_image, " FDE "), 1);
}

#[test]
fn partial_cie_compaction_keeps_later_personality_relocations() {
    if !available("llvm-mc") {
        return;
    }
    let t = TestDir::new();
    let object = assemble(
        &t,
        "x86_64-linux-gnu",
        ".text\nzero:\n.cfi_startproc\n.cfi_personality 0,p0\n.cfi_endproc\n\
        .section .text.live,\"ax\",@progbits\n.globl _start\n_start:\n.cfi_startproc\n.cfi_personality 0,p1\nnop\n.cfi_endproc\n\
        .section .text.personalities,\"ax\",@progbits\np0: ret\np1: ret\n",
    );
    let partial = t.path("partial.o");
    link(&t, false, &object, true, &partial);
    assert_eq!(records(&partial, " FDE "), 1);
    assert_eq!(records(&partial, " CIE"), 1);
    let final_image = t.path("final");
    link(&t, false, &partial, false, &final_image);
    assert_eq!(records(&final_image, " FDE "), 1);
}

#[test]
fn gnu_partial_preserves_opaque_zero_cfi_formats() {
    if !available("llvm-mc") {
        return;
    }
    for (wide, wide_fde, encoding, pointer, range) in [
        (true, true, 0x1b, ".long _start-.", ".long 0"),
        (false, true, 0x1b, ".long _start-.", ".long 0"),
        (false, false, 1, ".uleb128 0", ".uleb128 0"),
        (false, false, 9, ".sleb128 0", ".sleb128 0"),
    ] {
        let t = TestDir::new();
        let prefix = if wide { ".long -1\n.quad" } else { ".long" };
        let id = if wide { ".quad" } else { ".long" };
        let fde_prefix = if wide_fde { ".long -1\n.quad" } else { ".long" };
        let fde_id = if wide_fde { ".quad" } else { ".long" };
        let source = format!(
            ".text\n.globl _start\n_start:nop\n.section .eh_frame,\"a\",@progbits\n.p2align 3\n\
            .Lcie:\n{prefix} .Lce-.Lcb\n.Lcb:{id} 0\n.byte 1\n.asciz \"zR\"\n.uleb128 1\n.sleb128 -8\n.byte 16\n\
            .uleb128 1\n.byte {encoding}\n.p2align 3\n.Lce:\n{fde_prefix} .Lfe-.Lfb\n.Lfb:{fde_id} .-.Lcie\n\
            {pointer}\n{range}\n.uleb128 0\n.p2align 3\n.Lfe:\n"
        );
        let object = assemble(&t, "x86_64-linux-gnu", &source);
        let partial = t.path("partial.o");
        link(&t, false, &object, true, &partial);
        assert_eq!(records(&partial, " FDE "), 1, "{wide}/{encoding}");
        assert_eq!(records(&partial, " CIE"), 1, "{wide}/{encoding}");
    }
}

#[test]
fn gnu_partial_aligned_ranges_skip_pointer_padding() {
    if !available("llvm-mc") {
        return;
    }
    for padding in [false, true] {
        let t = TestDir::new();
        let align = if padding { ".p2align 2" } else { ".p2align 3" };
        let object = assemble(
            &t,
            "x86_64-linux-gnu",
            &format!(
                ".text\n.globl _start\n_start:nop\n\
            .section .eh_frame,\"a\",@progbits\n.p2align 3\n.Lcie:\n.long .Lce-.Lcb\n.Lcb:.long 0\n\
            .byte 1\n.asciz \"zR\"\n.uleb128 1\n.sleb128 -8\n.byte 16\n.uleb128 1\n.byte 0x50\n\
            {align}\n.Lce:\n.long .Lfe-.Lfb\n.Lfb:.long .-.Lcie\n.p2align 3\n.quad _start\n.quad 0\n\
            .uleb128 0\n.p2align 3\n.Lfe:\n"
            ),
        );
        let partial = t.path("partial.o");
        link(&t, false, &object, true, &partial);
        assert_eq!(records(&partial, " FDE "), 0, "padding={padding}");
        assert_eq!(records(&partial, " CIE"), 0, "padding={padding}");
    }
}

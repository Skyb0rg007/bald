//! Capacity refusals must precede expensive proofs without losing reuse of
//! large pinned contributions that need no room in the patch segments.
use bald_test_support_incremental::{checked, compile_asm};
use std::path::Path;
use std::process::Command;

fn link(dir: &Path, cold: bool, inputs: &[&str]) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .env("BALD_CACHE", if cold { "0" } else { "cache" })
            .args([
                "--no-fork",
                "--threads=1",
                "--incremental",
                "--stats",
                "--build-id=none",
                "--eh-frame-hdr",
                "-e",
                "entry",
                "-o",
                if cold { "fresh" } else { "out" },
            ])
            .args(inputs),
    )
}

fn broad_local_data(unwind: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        &format!(
            ".text\n.globl entry\nentry: {}\n.section .note.GNU-stack,\"\",@progbits\n",
            if unwind { ".cfi_startproc\nret\n.cfi_endproc" } else { "ret" }
        ),
    );
    for (name, value) in [("base", 1), ("body", 2), ("next", 3)] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.local payload\npayload: .quad entry\n.fill 256,1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
    }
    let limit = bald_performance_policy::fast_relink::PRODUCTION.patch_count_limit();
    let inputs: Vec<_> = (0..limit + 1).map(|i| format!("input-{i}.o")).collect();
    std::fs::write(dir.join("inputs.rsp"), inputs.join("\n")).unwrap();
    for variant in ["base", "body"] {
        for path in &inputs {
            std::fs::copy(dir.join(format!("{variant}.o")), dir.join(path)).unwrap();
        }
        let log = link(dir, false, &["entry.o", "@inputs.rsp"]);
        if variant == "body" {
            // More objects than a patch lays out sooner than a link, which
            // is told before the room they would need is measured: as soon
            // as they are found to have changed.
            let reason =
                if unwind { "InspectionFilePolicy { candidates: " } else { "no unwind tables for re-placement" };
            assert!(log.contains(reason), "{log}");
            assert!(!log.contains("replace-prove:"), "{log}");
            assert!(!log.contains("replace-inputs:") && !log.contains("replace-scan:"), "{log}");
        }
    }
    link(dir, true, &["entry.o", "@inputs.rsp"]);
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), std::fs::read(dir.join("fresh")).unwrap());
    assert!(link(dir, false, &["entry.o", "@inputs.rsp"]).contains("null-link"));
    std::fs::copy(dir.join("next.o"), dir.join(&inputs[0])).unwrap();
    let log = link(dir, false, &["entry.o", "@inputs.rsp"]);
    assert!(log.contains("patch-link"), "{log}");
    link(dir, true, &["entry.o", "@inputs.rsp"]);
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), std::fs::read(dir.join("fresh")).unwrap());
}

#[test]
#[cfg(target_os = "linux")]
fn broad_local_data_declines_before_old_placements_and_binding_scans() {
    broad_local_data(true);
}

#[test]
fn unsupported_output_declines_before_foreign_input_proof() {
    broad_local_data(false);
}

fn localized_resize_without_unwind_tables(unwind: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        &format!(
            ".text\n.globl entry\nentry: {}\n.section .note.GNU-stack,\"\",@progbits\n",
            if unwind { ".cfi_startproc\nret\n.cfi_endproc" } else { "ret" }
        ),
    );
    let inputs = ["entry.o", "input.o", if unwind { "--no-eh-frame-hdr" } else { "--eh-frame-hdr" }];
    for (size, value) in [(4096, 1), (4112, 2), (4112, 3)] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "input",
            &format!(
                ".data\n.local payload\npayload: .quad entry\n.fill {size},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
        let log = link(dir, false, &inputs);
        if value == 2 {
            assert!(log.contains("no unwind tables for re-placement"), "{log}");
            for phase in ["replace-scan:", "replace-plan:"] {
                assert!(!log.contains(phase), "{log}");
            }
        } else if value == 3 {
            assert!(log.contains("patch-link"), "{log}");
        }
        link(dir, true, &inputs);
        assert_eq!(std::fs::read(dir.join("out")).unwrap(), std::fs::read(dir.join("fresh")).unwrap());
        assert!(link(dir, false, &inputs).contains("null-link"));
    }
}

#[test]
fn localized_resize_without_eh_frame_declines_before_binding_scan() {
    localized_resize_without_unwind_tables(false);
}

#[test]
fn localized_resize_without_eh_frame_header_declines_before_binding_scan() {
    localized_resize_without_unwind_tables(true);
}

#[test]
#[cfg(target_os = "linux")]
fn localized_resize_without_unwind_declines_before_binding_scan() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: movzbl payload(%rip),%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    for (name, size, value) in [("base", 4096, 1), ("resize", 4112, 2)] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.globl payload\npayload: .fill {size},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
    }
    std::fs::copy(dir.join("base.o"), dir.join("input.o")).unwrap();
    link(dir, false, &["entry.o", "input.o"]);
    std::fs::copy(dir.join("resize.o"), dir.join("input.o")).unwrap();
    let log = link(dir, false, &["entry.o", "input.o"]);
    assert!(log.contains("no unwind tables for re-placement"), "{log}");
    assert!(!log.contains("replace-inputs:"), "{log}");
    assert!(!log.contains("replace-scan:"), "{log}");
    assert!(!log.contains("replace-plan:"), "{log}");
    link(dir, true, &["entry.o", "input.o"]);
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), std::fs::read(dir.join("fresh")).unwrap());
    assert_eq!(Command::new(dir.join("out")).status().unwrap().code(), Some(2));
}

#[test]
#[cfg(target_os = "linux")]
fn an_unselected_rlib_definition_can_change_without_unwind_tables() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: call f\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "f",
        ".text\n.globl f\nf: mov $7,%eax\nret\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    std::fs::write(dir.join("lib.rmeta"), b"metadata").unwrap();
    for extra in ["", ".globl extra\nextra: ret\n"] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "unused",
            &format!(".text\n.globl unused\nunused: ret\n{extra}.section .note.GNU-stack,\"\",@progbits\n"),
        );
        checked(Command::new("llvm-ar").current_dir(dir).args(["rcs", "input.rlib", "f.o", "unused.o", "lib.rmeta"]));
        let log = link(dir, false, &["entry.o", "input.rlib"]);
        if !extra.is_empty() {
            assert!(log.contains("null-link"), "{log}");
        }
    }
    link(dir, true, &["entry.o", "input.rlib"]);
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), std::fs::read(dir.join("fresh")).unwrap());
    for output in ["out", "fresh"] {
        assert_eq!(Command::new(dir.join(output)).status().unwrap().code(), Some(7));
    }
}

#[test]
#[cfg(target_os = "linux")]
fn pinned_data_larger_than_patch_capacity_still_replaces_in_place() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: .cfi_startproc\nmovzbl payload(%rip),%edi\nmov $60,%eax\nsyscall\n.cfi_endproc\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    for (name, value, alias) in [("base", 1, ""), ("body", 2, ".globl alias\n.set alias,payload\n")] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.globl payload\npayload: .fill 524288,1,{value}\n{alias}.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
    }
    std::fs::copy(dir.join("base.o"), dir.join("input.o")).unwrap();
    link(dir, false, &["entry.o", "input.o"]);
    std::fs::copy(dir.join("body.o"), dir.join("input.o")).unwrap();
    let log = link(dir, false, &["entry.o", "input.o"]);
    assert!(log.contains("replace-link"), "{log}");
    link(dir, true, &["entry.o", "input.o"]);
    for output in ["out", "fresh"] {
        assert_eq!(Command::new(dir.join(output)).status().unwrap().code(), Some(2));
    }
}

/// A build that archives its objects is told that an edit rebuilds more
/// than a patch places sooner than a link from the archive's headers: a
/// member of another size than it was has changed. The archive is not read
/// to find that out, nor its members proved.
#[test]
fn a_resized_archive_member_past_the_limit_declines_before_the_archive_is_read() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let entry = ".text\n.globl entry\nentry: .cfi_startproc\nlea big(%rip), %rax\nret\n.cfi_endproc\n";
    compile_asm(dir, "x86_64-linux-gnu", "entry", &format!("{entry}.section .note.GNU-stack,\"\",@progbits\n"));
    let member = |bytes: usize| {
        let asm = format!(".data\n.globl big\nbig: .fill {bytes},1,7\n.section .note.GNU-stack,\"\",@progbits\n");
        compile_asm(dir, "x86_64-linux-gnu", "big", &asm);
        let _ = std::fs::remove_file(dir.join("libbig.a"));
        checked(Command::new("ar").current_dir(dir).args(["rcs", "libbig.a", "big.o"]));
    };
    member(3 << 20);
    link(dir, false, &["entry.o", "libbig.a"]);
    member((3 << 20) + 64);
    let log = link(dir, false, &["entry.o", "libbig.a"]);
    assert!(log.contains("re-place not tried: its changed inputs: InspectionBytePolicy"), "{log}");
    assert!(!log.contains("replace-inputs:") && !log.contains("replace-declined:"), "{log}");
}

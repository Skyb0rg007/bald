#![cfg(target_os = "linux")]
//! TLS and ordinary inputs cannot share one output section's storage model,
//! whatever the order, personality, partial link, script or parallel
//! binning; a warm link that fails keeps its earlier valid output.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;

const STACK: &str = ".section .note.GNU-stack,\"\",@progbits\n";
const MIXED: &str = "incompatible section flags";

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    Some(AsmLinks::new())
}

/// A warm and a fresh bald link of `objects` with `flags`, both meeting
/// `success`; the warm link's stderr.
fn compare(t: &AsmLinks, objects: &[&str], flags: &[&str], success: bool) -> String {
    t.incremental_pair(&t.bald("bald"), &[&["--threads=1"][..], flags, objects].concat(), success)
}

fn rejected(t: &AsmLinks, objects: &[&str], flags: &[&str]) {
    let stderr = compare(t, objects, flags, false);
    assert!(stderr.contains(MIXED), "{objects:?} {flags:?}: {stderr}");
}

#[test]
fn a_warm_output_survives_an_edit_that_changes_the_tls_model() {
    let Some(t) = setup() else { return };
    let plain =
        t.obj("plain", &format!(".section .mixed,\"aw\",@nobits\n.zero 8\n.text\n.globl _start\n_start:ret\n{STACK}"));
    for tls in [false, true, false] {
        let flags = if tls { "awT" } else { "aw" };
        let edited = t.obj("edited", &format!(".section .mixed,\"{flags}\",@nobits\n.zero 8\n{STACK}"));
        compare(&t, &[&plain, &edited], &["--personality=gnu"], !tls);
    }
}

#[test]
fn mixed_flags_are_rejected_in_both_orders_and_partial_links() {
    let Some(t) = setup() else { return };
    let tls = t.obj(
        "tls",
        &format!(".section .mixed,\"awT\",@nobits\n.globl tv\n.type tv,@tls_object\ntv:.zero 8\n.size tv,8\n{STACK}"),
    );
    let plain = t.obj(
        "plain",
        &format!(
            ".section .mixed,\"aw\",@nobits\n.globl ordinary\n.type ordinary,@object\nordinary:.zero 8\n.size ordinary,8\n\
             .text\n.globl _start\n_start:ret\n{STACK}"
        ),
    );
    for mode in ["--personality=gnu", "--personality=lld"] {
        for objects in [[&tls, &plain], [&plain, &tls]] {
            let extras: [&[&str]; 3] = [&[], &["-r"], &["--gc-sections", "-u", "tv", "-u", "ordinary"]];
            for extra in extras {
                rejected(&t, &objects.map(String::as_str), &[&[mode][..], extra].concat());
            }
        }
    }
}

#[test]
fn scripts_validate_the_actual_output_merge() {
    let Some(t) = setup() else { return };
    let tls = t.obj(
        "tls",
        &format!(".section .tls_input,\"awT\",@nobits\n.globl tv\n.type tv,@tls_object\ntv:.zero 8\n{STACK}"),
    );
    let plain = t.obj(
        "plain",
        &format!(".section .plain_input,\"aw\",@nobits\n.globl ordinary\nordinary:.zero 8\n.text\n.globl _start\n_start:ret\n{STACK}"),
    );
    let objects = [tls.as_str(), &plain];
    for mode in ["--personality=gnu", "--personality=lld"] {
        let flags = [mode, "-T", "layout.ld"];
        for inputs in ["*(.tls_input) *(.plain_input)", "*(.plain_input) *(.tls_input)"] {
            t.write(
                "layout.ld",
                &format!("SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} .mixed : {{ {inputs} }} }}"),
            );
            rejected(&t, &objects, &flags);
        }
        t.write(
            "layout.ld",
            "SECTIONS { . = 0x400000; .text : { *(.text) } .tls : { *(.tls_input) } .plain : { *(.plain_input) } }",
        );
        compare(&t, &objects, &flags, true);
        t.write(
            "layout.ld",
            "SECTIONS { . = 0x400000; .text : { *(.text) } .plain : { *(.plain_input) } /DISCARD/ : { *(.tls_input) } }",
        );
        compare(&t, &objects, &flags, true);
    }
}

#[test]
fn parallel_binning_checks_chunks_and_cross_file_merges() {
    let Some(t) = setup() else { return };
    let padding: String = (0..8200).map(|i| format!(".section .data.pad{i},\"aw\",@progbits\n.byte 0\n")).collect();
    let entry = t.obj("entry", &format!(".text\n.globl _start\n_start:ret\n{padding}{STACK}"));
    let tls = t.obj("tls", &format!(".section .mixed,\"awT\",@nobits\n.zero 8\n{STACK}"));
    let plain = t.obj("plain", &format!(".section .mixed,\"aw\",@nobits\n.zero 8\n{STACK}"));
    for objects in [[&entry, &tls, &plain], [&entry, &plain, &tls]] {
        rejected(&t, &objects.map(String::as_str), &["--personality=gnu"]);
    }
    let combined = t.obj(
        "combined",
        &format!(".section .first,\"awT\",@nobits\n.zero 8\n.section .second,\"aw\",@nobits\n.zero 8\n{STACK}"),
    );
    t.write(
        "chunk.ld",
        "SECTIONS { . = 0x400000; .text : { *(.text) } .mixed : { *(.first .second) } .data : { *(.data*) } }",
    );
    rejected(&t, &[&entry, &combined], &["--personality=gnu", "-T", "chunk.ld"]);
}

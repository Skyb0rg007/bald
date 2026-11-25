#![cfg(target_os = "linux")]
//! Round-35 audit: AArch64 GOT reach after 09fcb610c/bb60f0066, and empty
//! output sections placed at far addresses.

use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn run(command: &mut Command, context: &str) -> Output {
    let output = command.env("BALD_CACHE", "0").output().expect("spawn tool");
    assert!(output.status.success(), "{context}: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn symbol(dir: &Path, image: &str, name: &str) -> u64 {
    let output = run(Command::new("nm").current_dir(dir).arg(image), "nm");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[2] == name).then(|| u64::from_str_radix(fields[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} missing from {image}"))
}

/// Severity: rejection. Input: realistic-asm (a marker label in an empty
/// section, e.g. a shared-memory window base, placed far away by a script).
/// Rule: GNU ld 2.44 (never relaxes) and LLD 23 (`tryRelaxAdrpLdr` checks the
/// final distance) keep the `adrp`/`ldr` GOT load of a target more than
/// ±4 GiB from the site, so `.hi 0x200000000 : { *(.hi) }` holding only the
/// label `far` links and the load yields 0x200000000. bald (both the `ld`
/// and `ld.lld` personalities) relaxes the load and then fails "relocation
/// R_AARCH64_ADR_GOT_PAGE against `far` GOT page out of ±4GB range": the
/// short-image fast path in bald-got-reach `extend_far_targets` skips the
/// reach walk because `long_image` ignores zero-size output sections, the
/// object has no large st_value and the script assigns no large symbol.
/// Likely crate: crates/bald-got-reach/src/lib.rs (`long_image`).
#[test]
fn aarch64_got_load_of_label_in_far_empty_section_keeps_its_slot() {
    for tool in ["aarch64-linux-gnu-as", "nm"] {
        if !have(tool) {
            eprintln!("skipping: {tool} is not available");
            return;
        }
    }
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    std::fs::write(
        dir.join("start.s"),
        ".text\n.globl _start\n.type _start,%function\n_start:\n\
         adrp x0, :got:far\nldr x0, [x0, :got_lo12:far]\n\
         movz x1, #:abs_g3:far\nmovk x1, #:abs_g2_nc:far\n\
         movk x1, #:abs_g1_nc:far\nmovk x1, #:abs_g0_nc:far\n\
         cmp x0, x1\ncset x0, ne\nmov x8, #93\nsvc #0\n",
    )
    .unwrap();
    std::fs::write(dir.join("marker.s"), ".section .hi,\"a\"\n.globl far\nfar:\n").unwrap();
    std::fs::write(
        dir.join("far.ld"),
        "SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x10000);\n\
         .got : { *(.got) *(.got.plt) } .data : { *(.data) } .bss : { *(.bss) }\n\
         .hi 0x200000000 : { *(.hi) } }\n",
    )
    .unwrap();
    for name in ["start", "marker"] {
        run(
            Command::new("aarch64-linux-gnu-as")
                .current_dir(dir)
                .arg(format!("{name}.s"))
                .arg("-o")
                .arg(format!("{name}.o")),
            "assemble",
        );
    }
    let qemu = ["qemu-aarch64", "qemu-aarch64-static"].into_iter().find(|tool| have(tool));
    for personality in ["ld", "ld.lld"] {
        std::os::unix::fs::symlink(bald_executable(), dir.join(personality)).unwrap();
        for (placement, arguments) in
            [("script", vec!["-T", "far.ld"]), ("section-start", vec!["--section-start=.hi=0x200000000"])]
        {
            let image = format!("{personality}-{placement}.out");
            run(
                Command::new(dir.join(personality))
                    .current_dir(dir)
                    .args(["-static", "-e", "_start", "start.o", "marker.o"])
                    .args(arguments)
                    .args(["-o", &image]),
                &format!("bald {personality}/{placement}: GNU ld 2.44 and LLD 23 both link this"),
            );
            assert_eq!(symbol(dir, &image, "far"), 0x2_0000_0000, "{personality}/{placement}");
            if let Some(qemu) = qemu {
                run(
                    Command::new(qemu).current_dir(dir).arg(&image),
                    &format!("{personality}/{placement}: GOT load must give far"),
                );
            }
        }
    }
}

/// Severity: wrong-output. Input: realistic-asm (a marker label in an
/// otherwise empty section placed with `-Wl,--section-start`).
/// Rule: GNU ld 2.44 drops the empty output section `.hi` but
/// `_bfd_fix_excluded_sec_syms` keeps its symbols' addresses:
/// `ld --section-start=.hi=0x20000000 a.o hi.o` gives `far` = 0x20000000
/// (in the symbol table and in `.quad far`). bald's GNU personality gives
/// `far` = 0 in both (with a `-T` description `.hi 0x20000000 : {...}` it is
/// right, and so is the ld.lld personality). Same on x86-64 and AArch64.
/// Consequence: code taking the marker's address gets a null pointer.
/// Likely crate: GNU `--section-start` orphan placement in bald-layout
/// (empty orphan dropped before its address is recorded for its symbols).
#[test]
fn gnu_section_start_of_empty_orphan_keeps_its_symbol_address() {
    for tool in ["as", "nm", "objdump"] {
        if !have(tool) {
            eprintln!("skipping: {tool} is not available");
            return;
        }
    }
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    std::fs::write(dir.join("a.s"), ".text\n.globl _start\n_start: ret\n.data\n.quad far\n").unwrap();
    run(Command::new("as").current_dir(dir).args(["a.s", "-o", "a.o"]), "as");
    std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
    for (stem, flags, align, address, expected, bytes) in [
        ("alloc", "a", 1, 0x2000_0000u64, 0x2000_0000u64, "00000020 00000000"),
        ("nonalloc", "", 1, 0x2000_0000, 0x2000_0000, "00000020 00000000"),
        ("aligned-alloc", "a", 4096, 0x2000_0003, 0x2000_1000, "00100020 00000000"),
        ("aligned-nonalloc", "", 4096, 0x2000_0003, 0x2000_1000, "00100020 00000000"),
    ] {
        let source = format!("hi-{stem}.s");
        let object = format!("hi-{stem}.o");
        let image = format!("out-{stem}");
        let placement = format!("--section-start=.hi={address:#x}");
        std::fs::write(dir.join(&source), format!(".section .hi,\"{flags}\"\n.balign {align}\n.globl far\nfar:\n"))
            .unwrap();
        run(Command::new("as").current_dir(dir).arg(&source).arg("-o").arg(&object), "as");
        run(
            Command::new(dir.join("ld")).current_dir(dir).args(["-static", "a.o", &object, &placement, "-o", &image]),
            "bald ld",
        );
        assert_eq!(symbol(dir, &image, "far"), expected, "GNU ld 2.44 keeps the requested address and input alignment");
        let dump = run(Command::new("objdump").current_dir(dir).args(["-s", "-j", ".data", &image]), "objdump");
        let dump = String::from_utf8_lossy(&dump.stdout);
        assert!(dump.contains(bytes), ".quad far must hold {expected:#x}:\n{dump}");
    }
}

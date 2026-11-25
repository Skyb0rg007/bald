#![cfg(target_os = "linux")]
//! Round-37 audit: empty allocated sections holding only labels (after
//! 87264fe31), i386 TLS text fixups (e33b07e97) and INSERT alignment
//! (e84864302).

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

/// Severity: wrong-output. Input: compiler-generated (a C table whose
/// start marker is a zero-length array in its own section, placed by an
/// `INSERT AFTER .data` script, as projects add custom tables to the
/// default layout).
/// Rule: GNU ld 2.44 removes an output section that ends up empty (no
/// bytes, no `KEEP`, no assignment) without moving `.`, also when the
/// section came from an `INSERT` script and has an output `ALIGN`: with
/// `SECTIONS { .hooks : ALIGN(0x10000) { *(.hooks) } } INSERT AFTER .data;`
/// and an empty `.hooks` input, `.bss` stays right after `.data`
/// (`buffer` = 0x402020, one RW LOAD with filesz 4) and only the label
/// `hooks_start` reads 0x410000. bald's GNU personality follows that rule
/// for the same layout written as a full `-T` script (and documents it in
/// docs/compatibility.md), but under `INSERT` it advances `.` to the
/// removed section's alignment: `.bss` moves to 0x410000 (`buffer` =
/// 0x410000) and the RW LOAD gets `p_align` 0x10000 with ~56 KiB of file
/// padding. The same happens on ARM (`arm-linux-gnueabihf` glibc static:
/// `.bss` at 0x80000 instead of right after `.data`). With no `.hooks`
/// input at all bald keeps `.bss` in place; with `KEEP` both linkers move it.
/// Likely crate: the INSERT replay of removed outputs
/// (`crates/bald-layout-script-regions/src/lib.rs` `insert_dot` /
/// `crates/bald-layout-script-walk`).
#[test]
fn gnu_insert_of_an_empty_aligned_label_section_does_not_move_bss() {
    for tool in ["gcc", "nm"] {
        if !have(tool) {
            eprintln!("skipping: {tool} is not available");
            return;
        }
    }
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    std::fs::write(
        dir.join("f.c"),
        "__attribute__((section(\".hooks\"), used)) const char hooks_start[0];\n\
         int counter = 1;\nchar buffer[64];\n\
         void _start(void) { for (;;) buffer[counter]++; }\n",
    )
    .unwrap();
    std::fs::write(dir.join("h.ld"), "SECTIONS { .hooks : ALIGN(0x10000) { *(.hooks) } } INSERT AFTER .data;\n")
        .unwrap();
    run(
        Command::new("gcc").current_dir(dir).args([
            "-O1",
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
            "-c",
            "f.c",
            "-o",
            "f.o",
        ]),
        "gcc -c",
    );
    std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
    let link = ["-static", "-T", "h.ld", "f.o", "-o"];
    run(Command::new(dir.join("ld")).current_dir(dir).args(link).arg("bald.out"), "bald ld");
    let hooks = symbol(dir, "bald.out", "hooks_start");
    let counter = symbol(dir, "bald.out", "counter");
    let buffer = symbol(dir, "bald.out", "buffer");
    assert_eq!(hooks, 0x41_0000, "the label keeps the removed section's aligned address");
    let gnu = Path::new("/opt/bald-test/binutils-2.44/bin/ld");
    if gnu.exists() {
        run(Command::new(gnu).current_dir(dir).args(link).arg("gnu.out"), "GNU ld 2.44");
        assert_eq!(buffer, symbol(dir, "gnu.out", "buffer"), "GNU ld 2.44 keeps .bss after .data");
    }
    assert!(
        buffer < hooks && buffer < counter + 0x1000,
        ".bss must stay right after .data (counter {counter:#x}), not at the removed \
         section's ALIGN: buffer {buffer:#x}"
    );
}

#![cfg(target_os = "linux")]
//! A call to a code label that is no function (no `.type %function`) keeps
//! the state its instruction names, as lld does ("interworking not
//! performed"): such a label carries no Thumb bit, so its value cannot say.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::clang_object;
use std::process::Command;

const CALLER: &str = ".arch armv7-a\n.syntax unified\n.thumb\n.text\n\
    .globl _start\n.type _start, %function\n.thumb_func\n_start:\n\
    bl label\n\tbl other\n\tblx alabel\n\tbl local\n\tbx lr\n\
    local:\n\tbx lr\n";
const CALLEES: &str = ".arch armv7-a\n.syntax unified\n.text\n\
    .thumb\n.globl label\nlabel:\n\tnop\n\tbx lr\n\
    .arm\n.globl alabel\nalabel:\n\tbx lr\n\
    .thumb\n.globl other\n.type other, %function\n.thumb_func\nother:\n\tbx lr\n";

/// The mnemonics of `_start`'s first four instructions.
fn start_calls(image: &std::path::Path) -> Vec<String> {
    let out = Command::new("llvm-objdump")
        .args(["-d", "--no-show-raw-insn", "--triple=thumbv7a"])
        .arg(image)
        .output();
    let Ok(out) = out else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let start = text.split("<_start>:").nth(1).unwrap_or_default();
    (start.lines().filter(|l| l.contains(':')))
        .take(4)
        .filter_map(|l| l.split_whitespace().nth(1).map(str::to_owned))
        .collect()
}

#[test]
fn thumb_calls_to_labels_keep_their_encoded_state() {
    let t = TestDir::new();
    let flags = ["--target=armv7a-linux-gnueabihf"];
    let caller = clang_object(&t.path("caller.s"), CALLER, &flags);
    let callees = clang_object(&t.path("callees.s"), CALLEES, &flags);
    let image = t.path("calls");
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    output_ok(
        Command::new(lld)
            .arg("-o")
            .arg(&image)
            .args([&caller, &callees]),
        "LLVM link",
    );
    let calls = start_calls(&image);
    if calls.is_empty() {
        eprintln!("skipping: no llvm-objdump");
        return;
    }
    // `label` is Thumb code but no function: BL stays BL, and BLX to the ARM
    // label `alabel` stays BLX. `other` is a Thumb function, so BL.
    assert_eq!(calls, ["bl", "bl", "blx", "bl"]);
}

#[test]
fn gnu_absolute_notype_targets_use_arm_state() {
    let t = TestDir::new();
    let source = ".arch armv7-a\n.syntax unified\n.thumb\n.text\n.globl _start\n.thumb_func\n_start: bl rom\n bx lr\n.globl rom\n.set rom, 0x11000\n";
    let object = clang_object(
        &t.path("rom.s"),
        source,
        &["--target=armv7a-linux-gnueabihf"],
    );
    let image = t.path("rom");
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "--section-start=.text=0x10000", "-o"])
            .arg(&image)
            .arg(object),
        "GNU link",
    );
    assert_eq!(start_calls(&image).first().map(String::as_str), Some("blx"));
}

//! Relinks must follow the dependencies of a phase or relocation form.
use bald_test_support_incremental::{compile, fixture, fresh_equal, link, relocated};

fn absolute_fields(triple: &str, relative: bool) {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        triple,
        "entry",
        if relative {
            ".text\n.globl entry\nentry: call target; ret\n"
        } else {
            ".text\n.globl entry\nentry: ret\n.data\n.rva target\n"
        },
        false,
    );
    for step in 0..4 {
        let base = 0x10000000_u64 + step * 0x10000;
        let target = base + 0x2000 + if step == 2 { 16 } else { 0 };
        compile(
            dir,
            triple,
            "target",
            &format!(".globl target\n.set target,{target}\n"),
            false,
        );
        let base_arg = format!("/base:{base}");
        let args = [
            "--no-fork",
            "--stats",
            "/incremental",
            "/release",
            "/timestamp:0",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            &base_arg,
            "entry.o",
            "target.o",
        ];
        let log = link(dir, &args, false);
        // PE applies relocation fields directly: nothing is replayed, and the
        // relinked image must still follow each effective address.
        assert_eq!(relocated(&log), 0, "step={step}: {log}");
        fresh_equal(dir, &args);
    }
}
#[test]
fn amd64_absolute_rel32_uses_the_effective_displacement() {
    absolute_fields("x86_64-pc-windows-msvc", true);
}
#[test]
fn i386_absolute_rel32_uses_the_effective_displacement() {
    absolute_fields("i686-pc-windows-msvc", true);
}
#[test]
fn amd64_absolute_rva_uses_the_effective_address() {
    absolute_fields("x86_64-pc-windows-msvc", false);
}
#[test]
fn i386_absolute_rva_uses_the_effective_address() {
    absolute_fields("i686-pc-windows-msvc", false);
}
#[test]
fn arm64_absolute_rva_uses_the_effective_address() {
    absolute_fields("aarch64-pc-windows-msvc", false);
}

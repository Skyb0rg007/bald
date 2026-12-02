#![cfg(target_os = "linux")]
//! A Thumb call from a shared library to an imported function goes
//! through its PLT entry. When the PLT is Thumb-only (an M-profile input)
//! the entry's code is Thumb and starts past its header: the call must be a
//! BL to that code, not a BLX into the middle of it.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

#[test]
fn gnu_arm_thumb_call_into_thumb_only_plt() {
    let dir = std::env::temp_dir().join(format!("bald-thumb-plt-call-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("t.s"),
        "\t.cpu cortex-m3\n\t.eabi_attribute 6, 10\n\t.eabi_attribute 7, 77\n\t.syntax unified\n\t.text\n\t.thumb\n\
         \t.thumb_func\n\t.globl foo\nfoo:\n\tbl bar\n\t.globl bar\n",
    )
    .unwrap();
    let run = |program: &str, args: &[&str]| {
        let out = Command::new(program).current_dir(&dir).env("BALD_CACHE", "0").args(args).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    run("llvm-mc", &["-triple=thumbv7m-linux-gnueabi", "-filetype=obj", "t.s", "-o", "t.o"]);
    let bald = bald_bfd_executable();
    run(bald.to_str().unwrap(), &["-flavor", "ld.bfd", "-shared", "t.o", "-o", "t.so"]);
    let text = run("llvm-objdump", &["-d", "t.so"]);
    let call = text.lines().skip_while(|line| !line.contains("<foo>:")).nth(1).expect(&text);
    assert!(call.contains("\tbl\t") && !call.contains("blx"), "{call}");
    // The target is the entry's Thumb code: its movw.
    let target = call.split("\tbl\t0x").nth(1).and_then(|rest| rest.split_whitespace().next()).expect(call);
    let at = text.lines().find(|line| line.trim_start().starts_with(&format!("{target}:"))).expect(&text);
    assert!(at.contains("movw"), "{at}");
}

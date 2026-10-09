#![cfg(not(windows))]

//! ELF end-to-end tests: relinks the cache must not patch or reuse.

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_elf::elf_cache::{FAST_A_ASM, FAST_START_ASM, assert_verdict};
use bald_test_support_elf::elf_harness::{link_image, x86_64_host};

const UNCACHED: &[(&str, &str)] = &[("BALD_CACHE", "0")];

/// Change `FAST_A_ASM`'s `movl $0x2a, %eax` immediate to `value` in place:
/// a same-size code edit a patch-link would take.
fn edit_value(t: &TestDir, value: u8) {
    let object = t.path("a.o");
    let mut bytes = std::fs::read(&object).unwrap();
    let imm = bytes
        .windows(5)
        .position(|w| w[0] == 0xb8 && w[2..] == [0, 0, 0])
        .expect("movl $imm, %eax");
    bytes[imm + 1] = value;
    std::fs::write(&object, bytes).unwrap();
}

fn fast_objects() -> TestDir {
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    t
}

#[test]
fn relocatable_relinks_never_patch() {
    if !x86_64_host() {
        return;
    }
    let t = fast_objects();
    let (_, out) = t.link(&["--no-fork", "--stats", "-r"]);
    assert_verdict(&out, "full");
    edit_value(&t, 0x2b);
    let (cached, out) = t.link(&["--no-fork", "--stats", "-r"]);
    assert_verdict(&out, "full");
    let cached = std::fs::read(cached).unwrap();
    let fresh = link_image(&t, "fresh.o", &["-r"], UNCACHED);
    assert_eq!(cached, fresh, "a -r relink kept stale code");
    // Unchanged inputs still null-link.
    let (_, out) = t.link(&["--no-fork", "--stats", "-r"]);
    assert_verdict(&out, "null");
}

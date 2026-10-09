#![cfg(not(windows))]

//! ELF end-to-end tests: relinks the cache must not patch or reuse.

use bald_test_support_base::elf_core::{TestDir, run};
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

#[test]
fn patch_links_leave_hard_link_peers_alone() {
    if !x86_64_host() {
        return;
    }
    let t = fast_objects();
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    let peer = t.path("peer");
    std::fs::hard_link(&exe, &peer).unwrap();
    edit_value(&t, 0x2b);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x2b));
    assert_eq!(
        run(&peer).status.code(),
        Some(0x2a),
        "patched through a hard link"
    );

    // A full link would not keep an unusual executable mode in place either.
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    let before = std::fs::read(&exe).unwrap();
    edit_value(&t, 0x2c);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert_verdict(&out, "full");
    assert_eq!(run(&exe).status.code(), Some(0x2c));
    let mode = std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777;
    assert_ne!(
        mode, 0o700,
        "patched an output whose mode a full link replaces"
    );
    assert_ne!(before, std::fs::read(&exe).unwrap());
}

#[test]
fn symbol_list_file_edits_relink() {
    if !x86_64_host() {
        return;
    }
    for (option, before, after) in [
        (
            "--symbol-ordering-file",
            "value\n_start\n",
            "_start\nvalue\n",
        ),
        ("--retain-symbols-file", "value\n_start\n", "_start\n"),
    ] {
        let t = fast_objects();
        let list = t.path("list");
        let args = ["--no-fork", "--stats", option, list.to_str().unwrap()];
        std::fs::write(&list, before).unwrap();
        let (_, out) = t.link(&args);
        assert_verdict(&out, "full");
        std::fs::write(&list, after).unwrap();
        let (cached, out) = t.link(&args);
        assert_verdict(&out, "full");
        let fresh = link_image(&t, "fresh", &args[2..], UNCACHED);
        assert_eq!(
            std::fs::read(cached).unwrap(),
            fresh,
            "{option}: stale output"
        );
    }
}

#![cfg(not(windows))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_harness::x86_64_host;
use std::process::Command;

/// Links take the incremental layout unless the command line looks like a
/// release build or says otherwise.
#[test]
fn links_are_incremental_by_default_and_release_links_are_not() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("entry.s", ".text\n.globl _start\n_start: mov $42,%edi; mov $60,%eax; syscall\n", &[]);
    let link = |flags: &[&str]| {
        let output = Command::new(bald_executable())
            .current_dir(t.dir.path())
            .args(["--no-fork", "-o", "out", "entry.o"])
            .args(flags)
            .env("BALD_CACHE", "0")
            .env_remove("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(run(&t.path("out")).status.code(), Some(42));
        std::fs::read(t.path("out")).unwrap()
    };
    let incremental = link(&["--incremental"]);
    let full = link(&["--no-incremental"]);
    assert_ne!(incremental, full);
    assert_eq!(link(&[]), incremental);
    assert_eq!(link(&["--gc-sections"]), link(&["--gc-sections", "--incremental"]));
    for release in [&["-O1"][..], &["--icf=all"]] {
        let mut forced = release.to_vec();
        forced.push("--no-incremental");
        assert_eq!(link(release), link(&forced), "{release:?}");
        forced.pop();
        forced.push("--incremental");
        assert_ne!(link(release), link(&forced), "{release:?}");
    }
}

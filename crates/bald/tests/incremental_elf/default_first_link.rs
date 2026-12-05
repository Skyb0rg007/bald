#![cfg(not(windows))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_harness::x86_64_host;
use std::process::Command;

fn entry(status: u8) -> String {
    format!(".text\n.globl _start\n_start: mov ${status},%edi; mov $60,%eax; syscall\n")
}

/// A link that keeps its relink cache unasked (the incremental layout and
/// the cache both defaults) prepares none on its output's first link: a
/// build from scratch links most outputs once. The next link of it prepares
/// the cache, and the one after patches, unless the build moved the output
/// away after its last link, which leaves nothing to patch. Asked for, a
/// first link prepares at once.
#[test]
fn a_first_link_defers_an_unasked_cache_to_the_output_s_next_link() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    fn link(t: &TestDir, output: &str, flags: &[&str], status: i32) -> String {
        let result = Command::new(bald_executable())
            .current_dir(t.dir.path())
            .args(["--no-fork", "--stats", "-o", output, "entry.o"])
            .args(flags)
            .env_remove("BALD_CACHE")
            .env_remove("BALD_INCREMENTAL")
            .env_remove("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(result.status.success(), "{stderr}");
        assert_eq!(run(&t.path(output)).status.code(), Some(status));
        stderr
    }
    fn cache(t: &TestDir, output: &str) -> bool {
        t.path(&format!("{output}.bald-cache.d/{output}.bald-cache")).exists()
    }
    t.compile("entry.s", &entry(42), &["-g"]);
    let first = link(&t, "out", &[], 42);
    assert!(first.contains("cache preparation deferred (first link)"), "{first}");
    assert!(!cache(&t, "out"));
    let second = link(&t, "out", &[], 42);
    assert!(!second.contains("deferred"), "{second}");
    assert!(cache(&t, "out"), "the output's next link prepares the cache");
    t.compile("entry.s", &entry(43), &["-g"]);
    link(&t, "out", &[], 43);
    assert!(cache(&t, "out"));
    // A build that links each output under a temporary name and renames it
    // leaves nothing to patch: its next link prepares no cache either. One
    // that leaves the output where it was prepares again.
    link(&t, "renamed.tmp", &[], 43);
    std::fs::rename(t.path("renamed.tmp"), t.path("renamed")).unwrap();
    let again = link(&t, "renamed.tmp", &[], 43);
    assert!(again.contains("deferred (its last output was moved or changed)"), "{again}");
    assert!(!cache(&t, "renamed.tmp"));
    let kept = link(&t, "renamed.tmp", &[], 43);
    assert!(!kept.contains("deferred") && cache(&t, "renamed.tmp"), "{kept}");
    // Asked for, by option or variable, a cache is prepared at once.
    let asked = link(&t, "asked", &["--incremental"], 43);
    assert!(!asked.contains("deferred") && cache(&t, "asked"), "{asked}");
    let named = link(&t, "named", &["--cache=named.cache"], 43);
    assert!(!named.contains("deferred") && t.path("named.cache").exists(), "{named}");
}

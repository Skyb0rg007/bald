//! An image UUID does not identify the input plan or its folding policy.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::macho::{Md, assert_success, have_arm64_clang};
use std::process::Command;

#[test]
fn identical_images_cannot_revive_snapshots_from_an_earlier_policy() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let object = |name: &str, value| {
        t.cc_for("arm64-apple-macos11", &format!("{name}.s"), &format!(
            ".text\n.globl _{name}\n.private_extern _{name}\n_{name}: mov w0,#{value}\nret\n.subsections_via_symbols\n"
        ));
    };
    let link = |policy, fresh| {
        let output = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "-dylib",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-install_name",
                "/policy",
                "-no_fixup_chains",
                policy,
                "-o",
            ])
            .arg(t.path("out"))
            .args([t.path("foo.o"), t.path("bar.o")])
            .env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    t.path("cache").into_os_string()
                },
            )
            .output()
            .unwrap();
        assert_success(&output, "policy transition");
        String::from_utf8(output.stderr).unwrap()
    };
    object("foo", 7);
    object("bar", 8);
    link("-no_deduplicate", false);
    let old_image = std::fs::read(t.path("out")).unwrap();
    let old_snapshot = std::fs::read(t.path("cache.macho-patch")).unwrap();
    link("--icf=all", false);
    assert_eq!(old_image, std::fs::read(t.path("out")).unwrap());
    // No patch snapshot was recorded under ICF. Even a stale publication
    // of the old snapshot must not certify the new link's policy.
    std::fs::write(t.path("cache.macho-patch"), old_snapshot).unwrap();
    object("bar", 7);
    let log = link("--icf=all", false);
    assert!(!log.contains("patch-link:"), "{log}");
    let cached = std::fs::read(t.path("out")).unwrap();
    link("--icf=all", true);
    assert_eq!(cached, std::fs::read(t.path("out")).unwrap(), "{log}");
    // Returning to the patchable policy must still record usable state.
    link("-no_deduplicate", false);
    object("bar", 9);
    assert!(link("-no_deduplicate", false).contains("patch-link:"));
    assert!(link("-no_deduplicate", false).contains("null-link:"));
}

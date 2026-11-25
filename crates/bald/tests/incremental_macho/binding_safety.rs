//! Incremental binding choices must match a fresh link across ordinary edits.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::read_at_vmaddr;
use bald_test_support_macho::macho::{Md, assert_success, have_tools, objdump, sym_addr};
use std::path::{Path, PathBuf};
use std::process::Command;

struct Project {
    t: Md,
    arch: &'static str,
    chained: bool,
}
impl Project {
    fn new(arch: &'static str, chained: bool) -> Self {
        Self { t: Md::new(), arch, chained }
    }
    fn object(&self, name: &str, source: &str) {
        self.t.cc_for(
            &format!("{}-apple-macos14", self.arch),
            &format!("{name}.s"),
            &(source.to_owned() + "\n.subsections_via_symbols\n"),
        );
    }
    fn function(&self, name: &str, value: u32, weak: bool, hidden: bool) -> String {
        format!(
            ".text\n.globl _{name}\n{}{}_{name}: {}\n",
            if weak { format!(".weak_definition _{name}\n") } else { String::new() },
            if hidden { format!(".private_extern _{name}\n") } else { String::new() },
            if self.arch == "arm64" { format!("mov w0,#{value}\nret") } else { format!("mov ${value},%eax; retq") }
        )
    }
    fn link(&self, inputs: &[&str], fresh: bool) -> (PathBuf, String) {
        let (output, result) = self.try_link(inputs, fresh);
        assert_success(&result, "binding safety link");
        (output, String::from_utf8_lossy(&result.stderr).into_owned())
    }
    fn try_link(&self, inputs: &[&str], fresh: bool) -> (PathBuf, std::process::Output) {
        let directory = self.t.path(if fresh { "fresh" } else { "cached" });
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("app.dylib");
        let result = Command::new(bald_executable())
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--incremental",
                "-dylib",
                "-arch",
                self.arch,
                "-platform_version",
                "macos",
                "14",
                "14",
                "-install_name",
                "/bindings.dylib",
                if self.chained { "-fixup_chains" } else { "-no_fixup_chains" },
            ])
            .args(inputs.iter().map(|name| self.t.path(name)))
            .arg("-o")
            .arg(&output)
            .env("BALD_CACHE", if fresh { PathBuf::from("0") } else { self.t.path("cache") })
            .output()
            .unwrap();
        (output, result)
    }
    fn function_value(&self, image: &Path, name: &str) -> u32 {
        let data = std::fs::read(image).unwrap();
        bald_test_support_incremental::constant_return_value(sym_addr(image, name), self.arch == "arm64", |address| {
            read_at_vmaddr(&data, address, 8).unwrap().to_vec()
        })
    }
}
fn pointer(image: &Path, name: &str) -> u64 {
    u64::from_le_bytes(
        read_at_vmaddr(&std::fs::read(image).unwrap(), sym_addr(image, name), 8).unwrap().try_into().unwrap(),
    )
}
fn rebased(image: &Path, name: &str) -> bool {
    let address = sym_addr(image, name);
    objdump(&["--macho", "--rebase"], image).lines().any(|line| {
        line.split_whitespace()
            .any(|word| word.strip_prefix("0x").and_then(|word| u64::from_str_radix(word, 16).ok()) == Some(address))
    })
}
fn patched(log: &str) {
    assert!(log.contains("patch-link:"), "{log}");
}

#[test]
fn new_weak_copies_obey_current_link_order() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            for hidden in [false, true] {
                for earlier in [false, true] {
                    let p = Project::new(arch, chained);
                    p.object("entry", &p.function("entry", 0, false, false));
                    p.object("a", &p.function("other", 0, false, false));
                    p.object("b", &p.function("foo", 41, true, hidden));
                    let inputs = if earlier { ["entry.o", "a.o", "b.o"] } else { ["entry.o", "b.o", "a.o"] };
                    p.link(&inputs, false);
                    for value in [42, 43] {
                        p.object(
                            "a",
                            &(p.function("other", value, false, false) + &p.function("foo", value, true, hidden)),
                        );
                        let (cached, log) = p.link(&inputs, false);
                        let (fresh, _) = p.link(&inputs, true);
                        let expected = if earlier { value } else { 41 };
                        assert_eq!(p.function_value(&fresh, "_foo"), expected);
                        assert_eq!(
                            p.function_value(&cached, "_foo"),
                            expected,
                            "{arch}, hidden={hidden}, earlier={earlier}: {log}"
                        );
                        // Later new losing copies and unchanged selection on
                        // subsequent body edits must retain the patch path.
                        if !earlier || value == 43 {
                            patched(&log);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn making_a_section_definition_absolute_updates_unchanged_consumers() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            let p = Project::new(arch, chained);
            p.object("entry", &(p.function("entry", 0, false, false) + ".data\n.globl _ptr\n_ptr: .quad _foo\n"));
            p.object("a", &(p.function("other", 0, false, false) + ".data\n.globl _foo\n_foo: .quad 7\n"));
            let inputs = ["entry.o", "a.o"];
            p.link(&inputs, false);
            p.object("a", &(p.function("other", 1, false, false) + ".globl _foo\n.set _foo,42\n"));
            let (cached, log) = p.link(&inputs, false);
            let (fresh, _) = p.link(&inputs, true);
            assert_eq!(pointer(&fresh, "_ptr"), 42);
            assert_eq!(pointer(&cached, "_ptr"), 42, "{log}");
            if !chained {
                assert!(!rebased(&cached, "_ptr"));
            }
        }
    }
}

#[test]
fn existing_losing_weak_copies_keep_archive_body_edits_patchable() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            let p = Project::new(arch, chained);
            p.object("entry", &(p.function("entry", 0, false, false) + ".data\n.quad _keep\n"));
            p.object("a", &(p.function("foo", 99, true, false) + &p.function("bar", 199, true, false)));
            p.object(
                "b",
                &(p.function("foo", 41, false, false)
                    + &p.function("bar", 42, false, false)
                    + &p.function("keep", 43, false, false)),
            );
            p.t.archive("libb.a", &[&p.t.path("b.o")]);
            let inputs = ["entry.o", "a.o", "libb.a"];
            p.link(&inputs, false);
            p.object("a", &(p.function("foo", 100, true, false) + &p.function("bar", 200, true, false)));
            let (cached, log) = p.link(&inputs, false);
            let (fresh, _) = p.link(&inputs, true);
            assert_eq!(p.function_value(&cached, "_foo"), 41, "{log}");
            assert_eq!(p.function_value(&fresh, "_foo"), 41);
            assert_eq!(p.function_value(&cached, "_bar"), 42, "{log}");
            assert_eq!(p.function_value(&fresh, "_bar"), 42);
            patched(&log);
        }
    }
}

#[test]
fn absolute_definitions_becoming_sections_record_future_rebases() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let p = Project::new(arch, false);
        p.object("entry", &(p.function("entry", 0, false, false) + ".data\n.space 64\n"));
        p.object("a", &(p.function("other", 0, false, false) + ".globl _foo\n.set _foo,42\n"));
        p.object("b", ".data\n.globl _ptr\n_ptr: .quad 0\n");
        let inputs = ["entry.o", "a.o", "b.o"];
        p.link(&inputs, false);
        p.object("a", &(p.function("other", 1, false, false) + ".data\n.globl _foo\n_foo: .quad 42\n"));
        patched(&p.link(&inputs, false).1);
        p.object("b", ".data\n.globl _ptr\n_ptr: .quad _foo\n");
        let (cached, log) = p.link(&inputs, false);
        patched(&log);
        let (fresh, _) = p.link(&inputs, true);
        assert!(rebased(&fresh, "_ptr"));
        assert!(rebased(&cached, "_ptr"), "missing ASLR rebase: {log}");
        assert_eq!(pointer(&cached, "_ptr"), sym_addr(&cached, "_foo"));
    }
}

#[test]
fn a_promoted_strong_definition_keeps_winning_without_full_links() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            for hidden in [false, true] {
                let p = Project::new(arch, chained);
                p.object("entry", &p.function("entry", 0, false, false));
                p.object("a", &p.function("other", 0, false, false));
                p.object("b", &p.function("foo", 41, true, hidden));
                let inputs = ["entry.o", "a.o", "b.o"];
                p.link(&inputs, false);
                p.object("b", &p.function("foo", 42, false, hidden));
                patched(&p.link(&inputs, false).1);
                p.object("a", &(p.function("other", 1, false, false) + &p.function("foo", 99, true, hidden)));
                let (cached, log) = p.link(&inputs, false);
                patched(&log);
                let (fresh, _) = p.link(&inputs, true);
                assert_eq!(p.function_value(&cached, "_foo"), 42);
                assert_eq!(p.function_value(&fresh, "_foo"), 42);
            }
        }
    }
}

#[test]
fn weak_copies_losing_to_absolute_definitions_keep_absolute_fixups() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for value in [0, 42] {
            let p = Project::new(arch, false);
            p.object("entry", &(p.function("entry", 0, false, false) + ".data\n.space 64\n"));
            p.object("a", &p.function("other", 0, false, false));
            p.object("b", &format!(".globl _foo\n.set _foo,{value}\n"));
            let inputs = ["entry.o", "a.o", "b.o"];
            p.link(&inputs, false);
            p.object(
                "a",
                &(p.function("other", 1, false, false)
                    + &p.function("foo", 99, true, true)
                    + ".data\n.globl _ptr\n_ptr: .quad _foo\n"),
            );
            let (cached, log) = p.link(&inputs, false);
            let (fresh, _) = p.link(&inputs, true);
            assert_eq!(pointer(&fresh, "_ptr"), value);
            assert!(!rebased(&fresh, "_ptr"), "fresh absolute value must not slide");
            assert_eq!(pointer(&cached, "_ptr"), value, "{log}");
            assert!(!rebased(&cached, "_ptr"), "an absolute value must not slide: {log}");
            patched(&log);
        }
    }
}

#[test]
fn strong_names_sharing_weak_addresses_keep_their_own_strength() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            let p = Project::new(arch, chained);
            p.object(
                "entry",
                &(p.function("entry", 0, false, false) + ".data\n.space 64\n.globl _ptr\n_ptr: .quad _foo\n"),
            );
            p.object("a", ".data\n.globl _foo\n.private_extern _foo\n.weak_definition _foo\n_foo: .quad 41\n");
            let b = ".data\n.globl _foo,_alias\n.private_extern _foo,_alias\n.weak_definition _alias\n_foo:\n_alias: .quad ";
            p.object("b", &(b.to_owned() + "42\n"));
            let inputs = ["entry.o", "a.o", "b.o"];
            p.link(&inputs, false);
            p.object("b", &(b.to_owned() + "43\n.weak_definition _foo\n"));
            let (cached, log) = p.link(&inputs, false);
            let (fresh, _) = p.link(&inputs, true);
            // Both copies are hidden, so there are no dyld weak binds.
            let value = |image: &Path| {
                let target = pointer(image, "_ptr") & ((1 << 36) - 1);
                u64::from_le_bytes(
                    read_at_vmaddr(&std::fs::read(image).unwrap(), target, 8).unwrap().try_into().unwrap(),
                )
            };
            assert_eq!(value(&fresh), 41);
            assert_eq!(value(&cached), 41, "{arch}: {log}");
        }
    }
}

#[test]
fn removing_the_last_common_definition_diagnoses_unchanged_users() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            let p = Project::new(arch, chained);
            p.object(
                "entry",
                &(p.function("entry", 0, false, false) + ".data\n.space 64\n.globl _ptr\n_ptr: .quad _foo\n"),
            );
            p.object("a", &(p.function("other", 0, false, false) + ".comm _foo,8,3\n"));
            let inputs = ["entry.o", "a.o"];
            p.link(&inputs, false);
            p.object("a", &p.function("other", 1, false, false));
            let (_, cached) = p.try_link(&inputs, false);
            let (_, fresh) = p.try_link(&inputs, true);
            assert!(!fresh.status.success());
            assert!(
                !cached.status.success(),
                "missing undefined-symbol error: {}",
                String::from_utf8_lossy(&cached.stderr)
            );
            assert!(String::from_utf8_lossy(&cached.stderr).contains("undefined symbol"));
        }
    }
}

#[test]
fn absolute_definitions_ignore_section_only_weak_attributes() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            for order in [false, true] {
                let p = Project::new(arch, chained);
                p.object(
                    "entry",
                    &(p.function("entry", 0, false, false) + ".data\n.space 64\n.globl _ptr\n_ptr: .quad _foo\n"),
                );
                p.object("a", &p.function("other", 0, false, false));
                p.object("b", ".globl _foo\n.weak_definition _foo\n.set _foo,43\n");
                let inputs = if order { ["entry.o", "b.o", "a.o"] } else { ["entry.o", "a.o", "b.o"] };
                p.link(&inputs, false);
                p.object(
                    "a",
                    &(p.function("other", 1, false, false)
                        + ".data\n.globl _foo\n.weak_definition _foo\n.private_extern _foo\n_foo: .quad 44\n"),
                );
                let (cached, log) = p.link(&inputs, false);
                let (fresh, _) = p.link(&inputs, true);
                assert_eq!(pointer(&fresh, "_ptr"), 43, "absolute definition must win regardless of input order");
                assert_eq!(pointer(&cached, "_ptr"), 43, "{log}");
                if !chained {
                    assert!(!rebased(&cached, "_ptr"));
                }
                patched(&log);
                // Turning an absolute copy into another strong absolute
                // definition is a duplicate even with N_WEAK_DEF set before.
                p.object("a", ".globl _foo\n.set _foo,43\n");
                let (_, cached) = p.try_link(&inputs, false);
                let (_, fresh) = p.try_link(&inputs, true);
                assert!(!fresh.status.success());
                assert!(!cached.status.success());
            }
        }
    }
}

#[test]
fn common_proofs_follow_other_patches_and_archive_retirement() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            let p = Project::new(arch, chained);
            p.object(
                "entry",
                &(p.function("entry", 0, false, false)
                    + ".data\n.space 64\n.globl _ptr\n_ptr: .quad _foo\n.quad _keeper\n"),
            );
            p.object("a", &p.function("other", 0, false, false));
            p.object("b", ".comm _foo,8,3\n");
            p.object("keep", &p.function("keeper", 0, false, false));
            let archive = || {
                let path = p.t.path("lib.a");
                let _ = std::fs::remove_file(&path);
                path
            };
            p.t.archive(archive().to_str().unwrap(), &[&p.t.path("b.o"), &p.t.path("keep.o")]);
            let inputs = ["entry.o", "a.o", "lib.a"];
            p.link(&inputs, false);
            p.object("a", &p.function("other", 1, false, false));
            patched(&p.link(&inputs, false).1);
            p.t.archive(archive().to_str().unwrap(), &[&p.t.path("keep.o")]);
            let (_, cached) = p.try_link(&inputs, false);
            let (_, fresh) = p.try_link(&inputs, true);
            assert!(!fresh.status.success());
            assert!(!cached.status.success(), "retired common provider: {}", String::from_utf8_lossy(&cached.stderr));
        }
    }
}

#[test]
fn removing_suppressed_common_declarations_keeps_patching() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let p = Project::new(arch, false);
        p.object(
            "entry",
            &(p.function("entry", 0, false, false) + ".data\n.space 64\n.globl _ptr\n_ptr: .quad _foo\n"),
        );
        p.object("a", &(p.function("other", 0, false, false) + ".comm _foo,8,3\n"));
        p.object("b", ".data\n.globl _foo\n_foo: .quad 42\n");
        let inputs = ["entry.o", "a.o", "b.o"];
        p.link(&inputs, false);
        p.object("a", &p.function("other", 1, false, false));
        let (cached, log) = p.link(&inputs, false);
        patched(&log);
        let target = pointer(&cached, "_ptr");
        assert_eq!(read_at_vmaddr(&std::fs::read(cached).unwrap(), target, 8).unwrap(), 42u64.to_le_bytes());
    }
}

#[test]
fn absolute_weak_bits_do_not_export_private_definitions() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            let p = Project::new(arch, chained);
            p.object(
                "entry",
                &(p.function("entry", 0, false, false) + ".data\n.space 64\n.globl _ptr\n_ptr: .quad _foo\n"),
            );
            p.object("a", &p.function("other", 0, false, false));
            p.object("b", ".globl _foo\n.private_extern _foo\n.weak_definition _foo\n.set _foo,43\n");
            let inputs = ["entry.o", "a.o", "b.o"];
            let (initial, _) = p.link(&inputs, false);
            assert!(!objdump(&["--macho", "--exports-trie"], &initial).contains("_foo"));
            p.object("a", &p.function("other", 1, false, false));
            let (cached, log) = p.link(&inputs, false);
            patched(&log);
            let (fresh, _) = p.link(&inputs, true);
            for image in [cached, fresh] {
                assert_eq!(pointer(&image, "_ptr"), 43);
                assert!(!objdump(&["--macho", "--exports-trie"], &image).contains("_foo"));
            }
        }
    }
}

#[test]
fn new_common_definitions_replace_previous_imports() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let p = Project::new(arch, false);
        p.object("provider", ".data\n.globl _foo\n_foo: .quad 41\n");
        let result = Command::new(bald_executable())
            .args([
                "--no-fork",
                "-dylib",
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "14",
                "14",
                "-no_fixup_chains",
                "-install_name",
                "/provider.dylib",
            ])
            .arg(p.t.path("provider.o"))
            .arg("-o")
            .arg(p.t.path("provider.dylib"))
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert_success(&result, "common provider");
        p.object(
            "entry",
            &(p.function("entry", 0, false, false) + ".data\n.space 64\n.globl _ptr\n_ptr: .quad _foo\n"),
        );
        p.object("a", &p.function("other", 0, false, false));
        let inputs = ["entry.o", "a.o", "provider.dylib"];
        p.link(&inputs, false);
        p.object("a", &(p.function("other", 1, false, false) + ".comm _foo,8,3\n"));
        let (cached, log) = p.link(&inputs, false);
        let (fresh, _) = p.link(&inputs, true);
        assert!(rebased(&fresh, "_ptr"));
        assert!(rebased(&cached, "_ptr"), "new common still binds to a dylib: {log}");
        assert_ne!(pointer(&cached, "_ptr"), 0);
    }
}

fn dead_strip_archive_link(p: &Project, fresh: bool) -> (PathBuf, String) {
    let directory = p.t.path(if fresh { "fresh" } else { "cached" });
    std::fs::create_dir_all(&directory).unwrap();
    let output = directory.join("app.dylib");
    let result = Command::new(bald_executable())
        .args([
            "--no-fork",
            "--threads=1",
            "--stats",
            "--incremental",
            "-dead_strip",
            "-dylib",
            "-arch",
            p.arch,
            "-platform_version",
            "macos",
            "14",
            "14",
            "-install_name",
            "/bindings.dylib",
            if p.chained { "-fixup_chains" } else { "-no_fixup_chains" },
        ])
        .args(["entry.o", "libb.a", "a.o"].map(|name| p.t.path(name)))
        .arg("-o")
        .arg(&output)
        .env("BALD_CACHE", if fresh { PathBuf::from("0") } else { p.t.path("cache") })
        .output()
        .unwrap();
    assert_success(&result, "dead archive binding safety link");
    (output, String::from_utf8_lossy(&result.stderr).into_owned())
}

#[test]
fn new_weak_copies_of_dead_archive_definitions_require_replanning() {
    if !have_tools() {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for chained in [false, true] {
            for (old_weak, old_existing_copy) in [(false, false), (false, true), (true, false)] {
                let p = Project::new(arch, chained);
                p.object("entry", ".data\n.globl _root\n_root: .quad _keep\n");
                p.object(
                    "a",
                    &(p.function("other", 0, false, false)
                        + &if old_existing_copy { p.function("foo", 98, true, true) } else { String::new() }
                        + ".data\n.globl _ptr\n_ptr: .quad 0\n"),
                );
                p.object("b", &(p.function("foo", 41, old_weak, true) + &p.function("keep", 43, false, false)));
                p.t.archive("libb.a", &[&p.t.path("b.o")]);
                let (initial, _) = dead_strip_archive_link(&p, false);
                // _keep extracts the archive member; its private, unreferenced
                // _foo atom has no placement or recorded runtime address.
                assert!(!objdump(&["--macho", "--syms"], &initial).contains("_foo"));
                p.object(
                    "a",
                    &(p.function("other", 1, false, false)
                        + &p.function("foo", 99, true, true)
                        + ".data\n.globl _ptr\n_ptr: .quad _foo\n"),
                );
                let (cached, log) = dead_strip_archive_link(&p, false);
                let (fresh, _) = dead_strip_archive_link(&p, true);
                assert!(log.contains("fast relink declined:"), "{log}");
                assert!(!log.contains("patch-link:"), "{log}");
                assert!(
                    log.contains("_foo may preempt an archive member")
                        || log.contains("weak _foo may change its archive selection"),
                    "{log}"
                );
                // LLD 23.1.1 keeps the earlier archive definition even when
                // both definitions are weak; dead stripping does not change order.
                let expected = 41;
                assert_eq!(p.function_value(&fresh, "_foo"), expected);
                assert_eq!(p.function_value(&cached, "_foo"), expected, "{log}");
                if !old_weak {
                    assert_eq!(pointer(&cached, "_ptr"), sym_addr(&cached, "_foo"), "{log}");
                }
            }
        }
    }
}

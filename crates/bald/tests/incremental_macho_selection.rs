//! Inputs left out of the image still participate in loading and autolinking.
#![cfg(unix)]

use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::section;
use bald_test_support_macho::macho::have_arm64_clang;
use std::path::Path;
use std::process::{Command, Output};

struct Project(tempfile::TempDir);

fn success(output: Output) -> Output {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

impl Project {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("fresh")).unwrap();
        Self(temp)
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn compile(&self, name: &str, arch: &str, source: &str) {
        std::fs::write(self.path().join(format!("{name}.s")), source).unwrap();
        success(
            Command::new("clang")
                .current_dir(self.path())
                .args([
                    "-target",
                    &format!("{arch}-apple-macos11"),
                    "-c",
                    &format!("{name}.s"),
                    "-o",
                    &format!("{name}.o"),
                ])
                .output()
                .unwrap(),
        );
    }

    fn archive(&self) {
        success(
            Command::new("llvm-ar")
                .current_dir(self.path())
                .args(["rcs", "libunused.a", "unused.o"])
                .output()
                .unwrap(),
        );
    }

    fn dylib(&self, object: &str, name: &str, install: &str) {
        success(self.link(&[object, "-install_name", install, "-o", name], false, true));
    }

    fn link(&self, args: &[&str], incremental: bool, fresh: bool) -> Output {
        let mut command = Command::new(bald_executable());
        command.current_dir(self.path()).args([
            "--no-fork",
            "--stats",
            "-dylib",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11",
            "11",
            "-install_name",
            "/test/selection.dylib",
            "-o",
            if fresh { "fresh/out" } else { "out" },
        ]);
        if incremental {
            command.arg("--incremental");
        }
        command.args(args).env(
            "BALD_CACHE",
            if fresh {
                "0".into()
            } else {
                self.path().join("cache").into_os_string()
            },
        );
        command.output().unwrap()
    }

    fn agrees(&self, args: &[&str], incremental: bool) -> String {
        let output = success(self.link(args, incremental, false));
        success(self.link(args, incremental, true));
        assert!(
            std::fs::read(self.path().join("out")).unwrap()
                == std::fs::read(self.path().join("fresh/out")).unwrap(),
            "cached output differs from a scratch link: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stderr).unwrap()
    }
}

#[test]
fn unused_archive_members_can_become_objc_roots() {
    if !have_arm64_clang() {
        return;
    }
    for incremental in [false, true] {
        let t = Project::new();
        t.compile("anchor", "arm64", ".text\n.globl _anchor\n_anchor: ret\n");
        for section in ["__data", "__objc_classlist", "__data"] {
            t.compile(
                "unused",
                "arm64",
                &format!(".section __DATA,{section}\n.globl _unused\n_unused: .quad 42\n"),
            );
            t.archive();
            t.agrees(&["anchor.o", "libunused.a", "-ObjC"], incremental);
        }
    }
}

#[test]
fn unused_archive_members_can_change_autolink_libraries() {
    if !have_arm64_clang() {
        return;
    }
    for incremental in [false, true] {
        let t = Project::new();
        t.compile(
            "anchor",
            "arm64",
            ".text\n.globl _anchor\n_anchor: b _value\n",
        );
        t.compile("provider", "arm64", ".text\n.globl _value\n_value: ret\n");
        for library in ["old", "new"] {
            t.dylib(
                "provider.o",
                &format!("lib{library}.dylib"),
                &format!("/test/{library}.dylib"),
            );
        }
        for library in ["old", "new", "old"] {
            t.compile(
                "unused",
                "arm64",
                &format!(".text\n.globl _unused\n_unused: ret\n.linker_option \"-l{library}\"\n"),
            );
            t.archive();
            t.agrees(&["anchor.o", "libunused.a", "-L."], incremental);
        }
    }
}

#[test]
fn foreign_loose_objects_can_become_native_inputs() {
    if !have_arm64_clang() {
        return;
    }
    for incremental in [false, true] {
        let t = Project::new();
        t.compile("anchor", "arm64", ".text\n.globl _anchor\n_anchor: ret\n");
        for arch in ["x86_64", "arm64", "x86_64"] {
            t.compile("unused", arch, ".data\n.globl _unused\n_unused: .quad 42\n");
            t.agrees(&["anchor.o", "unused.o"], incremental);
        }
    }
}

#[test]
fn linked_objects_can_change_autolink_libraries() {
    if !have_arm64_clang() {
        return;
    }
    let t = Project::new();
    t.compile("provider", "arm64", ".text\n.globl _value\n_value: ret\n");
    for library in ["old", "new"] {
        t.dylib(
            "provider.o",
            &format!("lib{library}.dylib"),
            &format!("/test/{library}.dylib"),
        );
    }
    for library in ["old", "new", "old"] {
        t.compile(
            "anchor",
            "arm64",
            &format!(".text\n.globl _anchor\n_anchor: b _value\n.linker_option \"-l{library}\"\n"),
        );
        t.agrees(&["anchor.o", "-L."], true);
    }
}

#[test]
fn new_calls_prefer_unchanged_archive_members_over_dylibs() {
    if !have_arm64_clang() {
        return;
    }
    for kind in ["regular", "thin", "autolink"] {
        let t = Project::new();
        t.compile(
            "provider",
            "arm64",
            ".text\n.globl _value,_keep\n_value: ret\n_keep: ret\n",
        );
        t.dylib(
            "provider.o",
            "libprovider.dylib",
            t.path().join("libprovider.dylib").to_str().unwrap(),
        );
        t.compile(
            "unused",
            "arm64",
            ".text\n.globl _value\n_value: mov w0, #42\nret\n",
        );
        if kind == "thin" {
            success(
                Command::new("llvm-ar")
                    .current_dir(t.path())
                    .args(["rcsT", "libunused.a", "unused.o"])
                    .output()
                    .unwrap(),
            );
        } else {
            t.archive();
        }
        for call in ["nop", "bl _value"] {
            let autolink = if kind == "autolink" {
                ".linker_option \"-lunused\"\n"
            } else {
                ""
            };
            t.compile(
                "anchor",
                "arm64",
                &format!(".text\n.globl _anchor\n_anchor: bl _keep\n{call}\nret\n{autolink}"),
            );
            let archive = if kind == "autolink" {
                "-L."
            } else {
                "libunused.a"
            };
            t.agrees(&["anchor.o", archive, "libprovider.dylib"], true);
        }
    }
}

#[test]
fn added_cfstring_archive_members_are_forced_roots() {
    if !have_arm64_clang() {
        return;
    }
    let t = Project::new();
    t.compile("anchor", "arm64", ".text\n.globl _anchor\n_anchor: ret\n");
    t.compile("unused", "arm64", ".text\n.globl _unused\n_unused: ret\n");
    t.archive();
    t.agrees(&["anchor.o", "libunused.a", "-ObjC"], true);
    t.compile(
        "extra",
        "arm64",
        ".section __DATA,__cfstring\n.globl _constant\n_constant: .quad 0,0,0,0\n",
    );
    success(
        Command::new("llvm-ar")
            .current_dir(t.path())
            .args(["rcs", "libunused.a", "extra.o"])
            .output()
            .unwrap(),
    );
    t.agrees(&["anchor.o", "libunused.a", "-ObjC"], true);
}

#[test]
fn removing_an_unused_autolink_member_does_not_keep_its_library() {
    if !have_arm64_clang() {
        return;
    }
    let t = Project::new();
    t.compile("provider", "arm64", ".text\n.globl _value\n_value: ret\n");
    success(t.link(
        &[
            "provider.o",
            "-install_name",
            "/test/old.dylib",
            "-o",
            "libold.dylib",
        ],
        false,
        true,
    ));
    t.compile(
        "anchor",
        "arm64",
        ".text\n.globl _anchor\n_anchor: b _value\n",
    );
    t.compile(
        "unused",
        "arm64",
        ".text\n.globl _unused\n_unused: ret\n.linker_option \"-lold\"\n",
    );
    t.archive();
    t.agrees(&["anchor.o", "libunused.a", "-L."], true);
    success(
        Command::new("llvm-ar")
            .current_dir(t.path())
            .args(["d", "libunused.a", "unused.o"])
            .output()
            .unwrap(),
    );
    for fresh in [false, true] {
        let output = t.link(&["anchor.o", "libunused.a", "-L."], true, fresh);
        assert!(
            !output.status.success(),
            "a removed autolink still supplied _value"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("_value"));
    }
}

#[test]
fn body_edits_with_unchanged_loading_facts_keep_fast_paths() {
    if !have_arm64_clang() {
        return;
    }
    for incremental in [false, true] {
        let t = Project::new();
        for value in [42, 43, 44] {
            t.compile(
                "anchor",
                "arm64",
                &format!(".text\n.globl _anchor\n_anchor: mov w0, #{value}\nret\n"),
            );
            t.compile(
                "unused",
                "arm64",
                &format!(".text\n.globl _unused\n_unused: mov w0, #{value}\nret\n"),
            );
            t.archive();
            let output = success(t.link(&["anchor.o", "libunused.a"], incremental, false));
            success(t.link(&["anchor.o", "libunused.a"], incremental, true));
            let text = |name: &str| {
                let bytes = std::fs::read(t.path().join(name)).unwrap();
                let s = section(&bytes, "__text").unwrap();
                bytes[s.file_offset as usize..][..s.size as usize].to_vec()
            };
            // Incremental LINKEDIT retains its existing debug-map slots.
            assert_eq!(text("out"), text("fresh/out"));
            let stats = String::from_utf8_lossy(&output.stderr);
            if value != 42 {
                assert!(stats.contains("patch-link"), "{stats}");
            }
            let output = success(t.link(&["anchor.o", "libunused.a"], incremental, false));
            assert!(String::from_utf8_lossy(&output.stderr).contains("null-link"));
        }
    }
}

#[test]
fn moving_a_thin_archive_rechecks_its_relative_members() {
    if !have_arm64_clang() {
        return;
    }
    for incremental in [false, true] {
        let t = Project::new();
        t.compile(
            "anchor",
            "arm64",
            ".text\n.globl _anchor\n_anchor: b _value\n",
        );
        for (dir, value) in [("old", 42), ("new", 43)] {
            std::fs::create_dir(t.path().join(dir)).unwrap();
            t.compile(
                &format!("{dir}/member"),
                "arm64",
                &format!(".text\n.globl _value\n_value: mov w0, #{value}\nret\n"),
            );
            success(
                Command::new("llvm-ar")
                    .current_dir(t.path().join(dir))
                    .args(["rcsT", "libthin.a", "member.o"])
                    .output()
                    .unwrap(),
            );
        }
        assert_eq!(
            std::fs::read(t.path().join("old/libthin.a")).unwrap(),
            std::fs::read(t.path().join("new/libthin.a")).unwrap()
        );
        for archive in ["old/libthin.a", "new/libthin.a", "old/libthin.a"] {
            t.agrees(&["anchor.o", archive], incremental);
        }
    }
}

#[test]
fn unused_member_proofs_follow_each_accepted_generation() {
    if !have_arm64_clang() {
        return;
    }
    let t = Project::new();
    t.compile(
        "provider",
        "arm64",
        ".text\n.globl _value,_keep\n_value: ret\n_keep: ret\n",
    );
    t.dylib("provider.o", "libprovider.dylib", "/test/provider.dylib");
    let args = ["anchor.o", "libunused.a", "libprovider.dylib"];
    for (step, name, call) in [
        (0, "_value", "nop"),
        (1, "_unused", "nop"),
        (2, "_unused", "bl _value"),
        (3, "_value", "bl _value"),
    ] {
        t.compile(
            "anchor",
            "arm64",
            &format!(".text\n.globl _anchor\n_anchor: bl _keep\n{call}\nret\n.space 32768\n"),
        );
        t.compile(
            "unused",
            "arm64",
            &format!(".text\n.globl {name}\n{name}: mov w0,#42\nret\n"),
        );
        t.archive();
        let output = success(t.link(&args, true, false));
        let log = String::from_utf8_lossy(&output.stderr);
        if step == 1 || step == 2 {
            assert!(log.contains("patch-link"), "step={step}: {log}");
        }
        if step == 3 {
            success(t.link(&args, true, true));
            for image in ["fresh/out", "out"] {
                let symbols = success(
                    Command::new("llvm-nm")
                        .current_dir(t.path())
                        .args(["--defined-only", image])
                        .output()
                        .unwrap(),
                );
                assert!(
                    String::from_utf8_lossy(&symbols.stdout).contains(" _value"),
                    "{image} skipped the current archive provider: {log}"
                );
            }
        }
    }
}

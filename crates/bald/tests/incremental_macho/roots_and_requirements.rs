#![cfg(unix)]

use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_base::bald_executable;
use bald_test_support_incremental::checked;
use bald_test_support_macho::image::{read_at_vmaddr, symbol_table};
use std::path::Path;
use std::process::{Command, Output};

struct Project(tempfile::TempDir);
impl Project {
    fn new() -> Self {
        let p = Self(tempfile::tempdir().unwrap());
        p.compile("ballast", ".text\n.globl _anchor\n_anchor: ret\n.space 65536\n.section __TEXT,__kept,regular,pure_instructions+no_dead_strip\n.globl _kept_anchor\n_kept_anchor: ret\n.section __DATA,__ls,regular\n.globl _support_anchor\n_support_anchor: .quad 0\n");
        p
    }
    fn dir(&self) -> &Path {
        self.0.path()
    }
    fn compile(&self, name: &str, source: &str) {
        std::fs::write(self.dir().join(format!("{name}.s")), source).unwrap();
        checked(Command::new("clang").current_dir(self.dir()).args([
            "-target",
            "arm64-apple-macos11",
            "-c",
            &format!("{name}.s"),
            "-o",
            &format!("{name}.o"),
        ]));
    }
    fn link(&self, flags: &[&str], fresh: bool) -> Output {
        Command::new(bald_executable())
            .current_dir(self.dir())
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--incremental",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-S",
                "-o",
                if fresh { "fresh" } else { "out" },
            ])
            .args(flags)
            .args(["edit.o", "ballast.o"])
            .env("BALD_CACHE", if fresh { "0" } else { "cache" })
            .output()
            .unwrap()
    }
    fn ok(&self, flags: &[&str], fresh: bool) -> String {
        let output = self.link(flags, fresh);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stderr).unwrap()
    }
    fn value(&self, fresh: bool, name: &str) -> Option<Vec<u8>> {
        let image = std::fs::read(self.dir().join(if fresh { "fresh" } else { "out" })).unwrap();
        let symbol = symbol_table(&image).into_iter().find(|s| s.name == name)?;
        Some(read_at_vmaddr(&image, symbol.n_value, 8).unwrap().to_vec())
    }
}
const DYLIB: &[&str] = &["-dylib", "-install_name", "/roots"];

#[test]
fn removing_required_names_cannot_leave_stale_entry_or_initializer_metadata() {
    for requirement in [
        vec!["-static", "-e", "_required"],
        [DYLIB, &["-init", "_required"]].concat(),
        [DYLIB, &["-u", "_required"]].concat(),
        [DYLIB, &["-alias", "_required", "_alias"]].concat(),
        [DYLIB, &["-alias", "_alias", "_chain", "-alias", "_required", "_alias"]].concat(),
    ] {
        let p = Project::new();
        p.compile("edit", ".text\n.globl _required\n_required: ret\n");
        p.ok(&requirement, false);
        p.compile("edit", ".text\n.globl _replacement\n_replacement: ret\n");
        for fresh in [false, true] {
            let output = p.link(&requirement, fresh);
            if requirement.contains(&"-alias") {
                // As in ld64.lld, an undefined alias base is a warning. A
                // cached fallback must omit every alias just as a fresh link does.
                assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
                let image = std::fs::read(p.dir().join(if fresh { "fresh" } else { "out" })).unwrap();
                assert!(
                    !symbol_table(&image).iter().any(|s| matches!(s.name.as_str(), "_required" | "_alias" | "_chain"))
                );
                assert!(String::from_utf8_lossy(&output.stderr).contains("undefined base symbol"));
                continue;
            }
            assert!(
                !output.status.success(),
                "removed required symbol was accepted: {requirement:?}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let diagnostic = if requirement.contains(&"_chain") { "_alias" } else { "_required" };
            assert!(String::from_utf8_lossy(&output.stderr).contains(diagnostic));
        }
    }
}

#[test]
fn added_exports_and_retained_symbols_are_live_across_repeated_patches() {
    for (flags, attributes) in [
        ([DYLIB, &["-dead_strip"]].concat(), ".globl _new"),
        ([DYLIB, &["-dead_strip"]].concat(), ".no_dead_strip _new"),
        (
            [DYLIB, &["-dead_strip", "-exported_symbol", "_anchor"]].concat(),
            ".private_extern _new\n.no_dead_strip _new",
        ),
        (
            [DYLIB, &["-dead_strip", "-exported_symbol", "_anchor"]].concat(),
            ".section __TEXT,__kept,regular,pure_instructions+no_dead_strip\n.private_extern _new",
        ),
    ] {
        let p = Project::new();
        p.compile("edit", ".text\n.globl _old\n_old: ret\n.subsections_via_symbols\n");
        p.ok(&flags, false);
        for value in [42, 43, 44] {
            p.compile("edit", &format!(".text\n.globl _old\n_old: ret\n{attributes}\n_new: mov w0,#{value}\nret\n.subsections_via_symbols\n"));
            let log = p.ok(&flags, false);
            assert!(log.contains("patch-link:"), "{log}");
            p.ok(&flags, true);
            let current = p.value(false, "_new");
            assert!(current.is_some(), "patch lost a current root: {attributes}\n{log}");
            assert_eq!(current, p.value(true, "_new"));
            assert!(p.ok(&flags, false).contains("null-link:"));
        }
    }
}

#[test]
fn new_live_support_atoms_follow_current_dependencies() {
    for target in ["_old", "_anchor"] {
        let p = Project::new();
        let flags = [DYLIB, &["-dead_strip"]].concat();
        p.compile("edit", ".text\n.globl _old\n_old: ret\n");
        p.ok(&flags, false);
        p.compile("edit", &format!(".text\n.globl _old\n_old: ret\n.section __DATA,__ls,regular,live_support\n.private_extern _support\n_support: .quad {target}\n"));
        let log = p.ok(&flags, false);
        assert!(log.contains("patch-link:"), "{log}");
        p.ok(&flags, true);
        assert!(p.value(false, "_support").is_some(), "patch lost live_support to {target}: {log}");
        assert!(p.value(true, "_support").is_some());
    }
}

#[test]
fn executable_entry_candidates_cannot_disappear_or_change_silently() {
    use bald_test_support_macho::image::segments;
    use bald_test_support_macho::macho::Sdk;
    let sdk = Sdk::stand_in();
    let entry_word = |image: &[u8]| {
        let base = segments(image).into_iter().find(|s| s.name == "__TEXT").unwrap().vmaddr;
        let mut at = 32;
        loop {
            if Le::get_at::<u32>(image, at) == 0x8000_0028 {
                return Le::get_at::<u32>(
                    &read_at_vmaddr(image, base + Le::get_at::<u64>(image, at + 8), 4).unwrap(),
                    0,
                );
            }
            at += Le::get_at::<u32>(image, at + 4) as usize;
            assert!(at < image.len(), "missing LC_MAIN");
        }
    };
    for (extra, name, diagnostic) in [
        (vec![], "_main", "main"),
        (vec!["-e", "required"], "_required", "required"),
        (vec!["-e", "alias", "-alias", "_required", "_alias"], "_required", "alias"),
    ] {
        let p = Project::new();
        let flags = [&["-L", sdk.lib_dir(), "-lSystem"][..], &extra].concat();
        p.compile("edit", &format!(".text\n.globl {name}\n{name}: ret\n.subsections_via_symbols\n"));
        p.ok(&flags, false);
        p.compile("edit", ".text\n.globl _replacement\n_replacement: ret\n");
        for fresh in [false, true] {
            let result = p.link(&flags, fresh);
            assert!(
                !result.status.success(),
                "patch accepted a missing entry: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert!(
                String::from_utf8_lossy(&result.stderr).contains(diagnostic),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }
    let p = Project::new();
    let flags = ["-L", sdk.lib_dir(), "-lSystem"];
    p.compile("edit", ".text\n.globl _main\n_main: mov w0,#42\nret\n.subsections_via_symbols\n");
    p.ok(&flags, false);
    p.compile(
        "edit",
        ".text\n.globl __start,_main\n__start: mov w0,#43\nret\n_main: mov w0,#42\nret\n.subsections_via_symbols\n",
    );
    let log = p.ok(&flags, false);
    p.ok(&flags, true);
    let word = |name| entry_word(&std::fs::read(p.dir().join(name)).unwrap());
    assert_eq!(word("out"), word("fresh"), "{log}");
    assert_eq!(word("out"), 0x5280_0000 | (42 << 5));
}

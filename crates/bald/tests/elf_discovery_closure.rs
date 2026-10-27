#![cfg(target_os = "linux")]

//! Discovery closure (CORRECTNESS-BACKLOG D8): demand introduced while the
//! inputs are read reaches the inputs after it. Every case links with the
//! reference (GNU ld 2.44 or the pinned LLD) and with Bald in the same
//! personality, then compares acceptance and the defined text symbols.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::clang_object;
use bald_test_support_elf::elf_script::system_ld;
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::Path;
use std::process::Command;

fn command(t: &TestDir, lld: bool, reference: bool) -> Option<Command> {
    Some(match (lld, reference) {
        (false, true) => Command::new(system_ld()?),
        (true, true) => reference_lld(Flavor::LdLld),
        (false, false) => {
            let mut command = Command::new(bald_executable());
            command.env("BALD_CACHE", "off").arg("--no-fork");
            command
        }
        (true, false) => {
            let alias = t.path("ld.lld");
            if !alias.exists() {
                std::os::unix::fs::symlink(bald_executable(), &alias).unwrap();
            }
            let mut command = Command::new(alias);
            command.env("BALD_CACHE", "off");
            command
        }
    })
}

/// The sorted defined text symbols of an image, without the linker's own.
fn observe(image: &Path) -> String {
    let output = Command::new("nm").arg(image).output().unwrap();
    let mut names: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(
            |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                [_, "T" | "t", name] if !name.starts_with("__") && !name.starts_with("_e") => {
                    Some(name.to_owned())
                }
                _ => None,
            },
        )
        .collect();
    names.sort();
    names.join(" ")
}

/// `(reference, candidate)` observations of a link in the working directory.
fn compare(t: &TestDir, lld: bool, args: &[&str]) -> Option<(String, String)> {
    let mut seen = Vec::new();
    for reference in [true, false] {
        let image = t.path(if reference { "reference" } else { "candidate" });
        let _ = std::fs::remove_file(&image);
        let output = command(t, lld, reference)?
            .current_dir(t.path(""))
            .arg("-o")
            .arg(&image)
            .args(args)
            .output()
            .unwrap();
        seen.push(if output.status.success() {
            observe(&image)
        } else {
            "rejected".to_owned()
        });
    }
    let candidate = seen.pop().unwrap();
    Some((seen.pop().unwrap(), candidate))
}

fn assert_cases(t: &TestDir, cases: &[&[&str]]) {
    for &args in cases {
        for lld in [false, true] {
            let Some((reference, candidate)) = compare(t, lld, args) else {
                return;
            };
            assert_eq!(candidate, reference, "lld={lld} {args:?}");
        }
    }
}

fn fixture() -> Option<TestDir> {
    if !elf_x86_64_host() || system_ld().is_none() {
        return None;
    }
    Some(TestDir::new())
}

/// A linker script read as an input file adds its SEARCH_DIR to the path
/// for each `-l` after it (both references read it in turn), not for one
/// before it.
#[test]
fn positional_script_search_dir_reaches_later_libraries() {
    let Some(mut t) = fixture() else { return };
    t.obj("main.s", ".globl _start\n_start: call foo\n ret\n", &[]);
    let foo = t.obj("foo.s", ".globl foo\nfoo: ret\n", &[]);
    for dir in ["libdir", "d\u{ef}r"] {
        std::fs::create_dir(t.path(dir)).unwrap();
        let archive = t.path(&format!("{dir}/libfoo.a"));
        let status = Command::new("ar")
            .arg("rcs")
            .arg(&archive)
            .arg(&foo)
            .status()
            .unwrap();
        assert!(status.success());
    }
    std::fs::write(t.path("sd.ld"), "SEARCH_DIR(libdir)\n").unwrap();
    std::fs::write(t.path("sdu.ld"), "SEARCH_DIR(\"d\u{ef}r\")\n").unwrap();
    assert_cases(
        &t,
        &[
            &["main.o", "sd.ld", "-lfoo"],
            &["sd.ld", "main.o", "-lfoo"],
            &["main.o", "sdu.ld", "-lfoo"],
            &["main.o", "-lfoo", "sd.ld"],
        ],
    );
}

/// An input script's SEARCH_DIR also serves the libraries an extracted
/// member asks for through `.deplibs` (ld.lld; GNU ld reads no `.deplibs`).
#[test]
fn positional_script_search_dir_reaches_dependent_libraries() {
    let Some(mut t) = fixture() else { return };
    t.obj("main.s", ".globl _start\n_start: call wants\n ret\n", &[]);
    let wants = ".globl wants\nwants: call dep\n ret\n\
        .section .deplibs,\"MS\",@llvm_dependent_libraries,1\n.asciz \"dep\"\n";
    let wants = clang_object(&t.path("wants.s"), wants, &["--target=x86_64-linux-gnu"]);
    let dep = t.obj("dep.s", ".globl dep\ndep: ret\n", &[]);
    std::fs::create_dir(t.path("libdir")).unwrap();
    for (archive, member) in [("libwants.a", &wants), ("libdir/libdep.a", &dep)] {
        let status = Command::new("ar")
            .arg("rcs")
            .arg(t.path(archive))
            .arg(member)
            .status()
            .unwrap();
        assert!(status.success());
    }
    std::fs::write(t.path("sd.ld"), "SEARCH_DIR(libdir)\n").unwrap();
    for args in [
        ["main.o", "sd.ld", "libwants.a"],
        ["sd.ld", "libwants.a", "main.o"],
    ] {
        let Some((reference, candidate)) = compare(&t, true, &args) else {
            return;
        };
        assert_eq!(candidate, reference, "{args:?}");
        assert_eq!(candidate, "_start dep wants");
    }
}

#![cfg(target_os = "linux")]

//! Image-wide aggregates (ff79dcc5d:CORRECTNESS-BACKLOG.md D9): each one is reduced over
//! the reference's own contributor population. Every case links with GNU ld
//! 2.44 and the pinned LLD and with Bald in the same personality, then
//! compares the stack header, the stack note of a partial link and the x86
//! feature property.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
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
            if !reference_default_execstack(t) {
                command.args(["-z", "execstack-if-needed"]);
            }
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

fn readelf(flags: &str, image: &Path) -> String {
    let output = Command::new("readelf").arg(flags).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The PT_GNU_STACK flags (or `.note.GNU-stack` flags of a partial link)
/// and the x86 feature property of an output.
fn observe(image: &Path, relocatable: bool) -> String {
    let stack = if relocatable {
        let sections = readelf("-SW", image);
        sections.lines().find(|line| line.contains(".note.GNU-stack")).map(|line| {
            let exec = line.split_whitespace().rev().nth(3) == Some("X");
            if exec { "note X" } else { "note" }.to_owned()
        })
    } else {
        let headers = readelf("-lW", image);
        headers.lines().find(|line| line.contains("GNU_STACK")).map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            format!("stack {}", fields[6..fields.len() - 1].join(""))
        })
    };
    let notes = readelf("-nW", image);
    let feature =
        notes.lines().find_map(|line| line.trim().strip_prefix("Properties: x86 feature: ")).unwrap_or("none");
    format!("{} features {feature}", stack.as_deref().unwrap_or("no stack"))
}

/// `(reference, candidate)` observations of one link.
fn compare(t: &TestDir, lld: bool, args: &[&str]) -> Option<(String, String)> {
    let relocatable = args.contains(&"-r");
    let mut seen = Vec::new();
    for reference in [true, false] {
        let image = t.path(if reference { "reference" } else { "candidate" });
        let _ = std::fs::remove_file(&image);
        let output =
            command(t, lld, reference)?.current_dir(t.path("")).arg("-o").arg(&image).args(args).output().unwrap();
        seen.push(if output.status.success() {
            observe(&image, relocatable)
        } else {
            format!("rejected {}", String::from_utf8_lossy(&output.stderr))
        });
    }
    let candidate = seen.pop().unwrap();
    Some((seen.pop().unwrap(), candidate))
}

fn assert_cases(t: &TestDir, personalities: &[bool], cases: &[&[&str]]) {
    for &args in cases {
        for &lld in personalities {
            let Some((reference, candidate)) = compare(t, lld, args) else {
                return;
            };
            assert_eq!(candidate, reference, "lld={lld} {args:?}");
        }
    }
}

const NOTE: &str = ".pushsection .note.gnu.property,\"a\",@note\n.p2align 3\n\
    .long 4, 16, 5\n.asciz \"GNU\"\n.long 0xc0000002, 4, 3, 0\n.popsection\n";
const STACK: &str = ".section .note.GNU-stack,\"\",@progbits\n";

/// `cet.o` has IBT and SHSTK and a stack note; `bare.o` (GC-able code) and
/// `data.o` have neither; `empty.o` has only the assembler's empty sections;
/// `stack.o` has only a stack note; `xstack.o` an executable one; `ibt.o`
/// has IBT alone.
fn fixture() -> Option<TestDir> {
    if !elf_x86_64_host() || system_ld().is_none() {
        return None;
    }
    let mut t = TestDir::new();
    let start = ".text\n.globl _start\n_start: ret\n";
    t.obj("cet.s", &format!("{NOTE}{STACK}{start}"), &[]);
    t.obj("nostack.s", &format!("{NOTE}{start}"), &[]);
    t.obj("bare.s", ".section .text.unused,\"ax\"\n.globl unused\nunused: ret\n", &[]);
    t.obj("data.s", ".data\n.globl datum\ndatum: .long 1\n", &[]);
    t.obj("empty.s", "", &[]);
    t.obj("stack.s", STACK, &[]);
    t.obj("xstack.s", ".section .note.GNU-stack,\"x\",@progbits\n", &[]);
    let ibt = NOTE.replace(", 3, 0", ", 1, 0");
    t.obj("ibt.s", &format!("{ibt}.text\n.globl ibtfn\nibtfn: ret\n"), &[]);
    let bare = t.path("bare.o");
    let archive = Command::new("ar").arg("rcs").arg(t.path("libbare.a")).arg(&bare).status().unwrap();
    assert!(archive.success());
    std::fs::write(t.path("blob.bin"), b"blob").unwrap();
    Some(t)
}

/// GNU ld's stack aggregate: an input with sections but no
/// `.note.GNU-stack` asks for an executable stack on x86-64 (selected but
/// GC'd, data-only, empty and `-b binary` inputs alike; not an unextracted
/// member). Without any note or stack size there is no PT_GNU_STACK, and a
/// partial link keeps "no note" or marks the note executable for the next.
#[test]
fn gnu_stack_counts_inputs_without_a_note() {
    let Some(t) = fixture() else { return };
    assert_cases(
        &t,
        &[false],
        &[
            &["cet.o"],
            &["nostack.o"],
            &["nostack.o", "-pie"],
            &["nostack.o", "-z", "stack-size=0x10000"],
            &["cet.o", "bare.o"],
            &["cet.o", "bare.o", "--gc-sections"],
            &["cet.o", "data.o"],
            &["cet.o", "empty.o"],
            &["cet.o", "libbare.a"],
            &["cet.o", "--format=binary", "blob.bin", "--format=default"],
            &["nostack.o", "stack.o", "-shared"],
            &["cet.o", "bare.o", "-z", "noexecstack"],
            &["cet.o", "xstack.o"],
            &["-r", "cet.o", "bare.o"],
            &["-r", "cet.o", "stack.o"],
            &["-r", "nostack.o", "bare.o"],
        ],
    );
}

/// ld.lld ignores the notes: always a non-executable stack header.
#[test]
fn lld_stack_ignores_missing_notes() {
    let Some(t) = fixture() else { return };
    assert_cases(&t, &[true], &[&["nostack.o"], &["cet.o", "bare.o"], &["-r", "nostack.o", "bare.o"]]);
}

/// The x86 feature AND: every regular input counts, retained or not (GNU
/// ld and ld.lld merge before garbage collection); an unextracted member
/// and a shared library do not. A `-b binary` blob clears it in GNU ld,
/// which merges it as an input without properties, but not in ld.lld. A
/// `--just-symbols` file is an input too: GNU ld merges its notes as an
/// object's, ld.lld reads none and so clears the AND.
#[test]
fn feature_and_counts_the_reference_population() {
    let Some(t) = fixture() else { return };
    assert_cases(
        &t,
        &[false, true],
        &[
            &["cet.o", "bare.o", "--gc-sections"],
            &["cet.o", "data.o"],
            &["cet.o", "empty.o"],
            &["cet.o", "libbare.a"],
            &["cet.o", "--format=binary", "blob.bin", "--format=default"],
            &["--format=binary", "blob.bin", "--format=default", "cet.o"],
            &["cet.o", "--just-symbols=bare.o"],
            &["cet.o", "--just-symbols=ibt.o"],
        ],
    );
}

/// Distributions can configure GNU ld to require an explicit executable note.
fn reference_default_execstack(t: &TestDir) -> bool {
    static EXEC: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *EXEC.get_or_init(|| {
        let output = t.path("stack-policy-probe");
        let status = Command::new(system_ld().unwrap())
            .current_dir(t.path(""))
            .args(["cet.o", "bare.o", "-o"])
            .arg(&output)
            .output()
            .unwrap();
        assert!(status.status.success(), "{status:?}");
        observe(&output, false).starts_with("stack RWE")
    })
}

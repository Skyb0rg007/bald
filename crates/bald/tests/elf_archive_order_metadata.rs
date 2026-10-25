//! Archive weak winners follow extraction order, including cached and pipelined parsing.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::process::Command;

fn assemble(t: &TestDir, name: &str, source: &str) {
    let input = t.path(&format!("{name}.s"));
    std::fs::write(&input, source).unwrap();
    let out = Command::new("as")
        .arg(input)
        .arg("-o")
        .arg(t.path(&format!("{name}.o")))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn archive(t: &TestDir) {
    assert!(
        Command::new("ar")
            .arg("rcs")
            .arg(t.path("members.a"))
            .arg(t.path("a.o"))
            .arg(t.path("b.o"))
            .status()
            .unwrap()
            .success()
    );
}

fn link(t: &TestDir, linker: &Path, output: &str, cache: &Path, expected: i32, copies: usize) {
    let mut command = Command::new(linker);
    command.arg(t.path("start.o"));
    for index in 0..copies {
        command.arg(t.path(if index % 2 == 0 { "empty.o" } else { "one.o" }));
    }
    command
        .arg(t.path("members.a"))
        .arg("-o")
        .arg(t.path(output));
    if linker != Path::new("ld") {
        command.arg("--no-fork").env("BALD_CACHE", cache);
    }
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(t.path(output)).status().unwrap().code(),
        Some(expected)
    );
}

#[test]
fn weak_archive_winners_survive_materialization_and_member_edits() {
    if !available("as") || !available("ar") || !available("ld") {
        eprintln!("skipping: assembler, archiver or GNU ld is unavailable");
        return;
    }
    let bald = bald_executable();
    for (padded, copies) in [(false, 0), (false, 256), (true, 0), (true, 256)] {
        let t = TestDir::new();
        assemble(&t, "empty", ".text\n");
        assemble(
            &t,
            "one",
            ".text\n.weak unused_marker\nunused_marker: ret\n",
        );
        let padding = if padded {
            // Both member bodies together exceed the parse-pipeline threshold.
            ".section .debug_probe,\"\",@progbits\n.zero 5242880\n"
        } else {
            ""
        };
        assemble(
            &t,
            "start",
            ".text\n.globl _start\n_start: call root_b\nmov %eax,%edi\nmov $60,%eax\nsyscall\n",
        );
        assemble(
            &t,
            "a",
            &format!(
                ".text\n.globl root_a\nroot_a: ret\n.weak choice\n.type choice,@function\nchoice: mov $17,%eax\nret\n{padding}"
            ),
        );
        let b = |value| {
            format!(
                ".text\n.globl root_b\nroot_b: call root_a\njmp choice\n.weak choice\n.type choice,@function\nchoice: mov ${value},%eax\nret\n{padding}"
            )
        };
        assemble(&t, "b", &b(29));
        archive(&t);
        // A is earlier in the archive, but B is extracted first and supplies choice.
        link(&t, Path::new("ld"), "gnu", Path::new("0"), 29, copies);
        link(&t, &bald, "scratch", Path::new("0"), 29, copies);
        link(&t, &bald, "cached", &t.path("cache"), 29, copies);
        link(&t, &bald, "cached", &t.path("cache"), 29, copies);
        assemble(&t, "b", &b(31));
        archive(&t);
        link(&t, Path::new("ld"), "gnu", Path::new("0"), 31, copies);
        link(&t, &bald, "cached", &t.path("cache"), 31, copies);
        link(&t, &bald, "scratch", Path::new("0"), 31, copies);
    }
}

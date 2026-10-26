//! Archive weak winners follow extraction order, including cached and pipelined parsing.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_elf64_view::Elf64View;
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
    for (padding_bytes, copies, dense) in [
        (0, 0, false),
        (0, 256, false),
        (1 << 20, 0, false),
        (5 << 20, 0, false),
        (5 << 20, 256, false),
        (5 << 20, 0, true),
    ] {
        let t = TestDir::new();
        assemble(&t, "empty", ".text\n");
        assemble(
            &t,
            "one",
            ".text\n.weak unused_marker\nunused_marker: ret\n",
        );
        // The 2 MiB archive exercises automatic worker sizing; 10 MiB also
        // exceeds the parse-pipeline threshold for the two member bodies.
        let padding = if padding_bytes == 0 {
            String::new()
        } else {
            format!(".section .debug_probe,\"\",@progbits\n.zero {padding_bytes}\n")
        };
        assemble(
            &t,
            "start",
            ".text\n.globl _start\n_start: call root_b\nmov %eax,%edi\nmov $60,%eax\nsyscall\n",
        );
        // A partitioned namespace exercises the direct GNU ordered route too.
        let namespace = if dense {
            (0..16_384)
                .map(|index| format!(".globl pad_{index}\n.set pad_{index},1\n"))
                .collect::<String>()
        } else {
            String::new()
        };
        assemble(
            &t,
            "a",
            &format!(
                ".text\n.globl root_a\nroot_a: ret\n.weak choice\n.type choice,@function\nchoice: mov $17,%eax\nret\n{padding}{namespace}"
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

#[test]
fn one_global_object_keeps_self_relocations_and_metadata() {
    if !available("as") || !available("ld") {
        return;
    }
    let t = TestDir::new();
    assemble(
        &t,
        "start",
        ".text\n.globl _start\n_start:\nmovabs $node,%rax\ncmp %rax,(%rax)\njne 1f\nmov $42,%edi\njmp 2f\n1: mov $1,%edi\n2: mov $60,%eax\nsyscall\n",
    );
    let keep = t.path("keep.txt");
    std::fs::write(&keep, "_start\nnode\n").unwrap();
    let bald = bald_executable();
    for file_local in [false, true] {
        let prefix = if file_local {
            ".file \"provider.c\"\n"
        } else {
            ""
        };
        assemble(
            &t,
            "node",
            &format!(
                "{prefix}.data\n.globl node\n.type node,@object\nnode: .quad node\n.size node,8\n"
            ),
        );
        let data = std::fs::read(t.path("node.o")).unwrap();
        let view = Elf64View::parse(&data).unwrap();
        let symbols = view
            .sections()
            .find(|section| view.section_name(*section) == Some(b".symtab"))
            .unwrap();
        assert_eq!(
            (symbols.info(), symbols.size()),
            if file_local { (2, 72) } else { (1, 48) }
        );
        for flags in [
            vec![],
            vec!["--emit-relocs"],
            vec!["--incremental"],
            vec!["--strip-all"],
            vec!["--discard-all"],
            vec!["--gc-sections"],
            vec!["--emit-relocs", "--incremental"],
            vec!["--emit-relocs", "--discard-all"],
            vec!["--retain-symbols-file", keep.to_str().unwrap()],
        ] {
            let image = t.path("single.out");
            let output = Command::new(&bald)
                .args(&flags)
                .arg("--no-fork")
                .arg(t.path("start.o"))
                .arg(t.path("node.o"))
                .arg("-o")
                .arg(&image)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
            let bytes = std::fs::read(&image).unwrap();
            let elf = Elf64View::parse(&bytes).unwrap();
            let files = elf
                .sections()
                .find(|section| elf.section_name(*section) == Some(b".symtab"))
                .map_or(0, |section| {
                    bytes[section.file_range(bytes.len()).unwrap()]
                        .as_chunks::<24>()
                        .0
                        .iter()
                        .filter(|symbol| symbol[4] & 0xf == 4)
                        .count()
                });
            let expected_file = file_local
                && !flags.contains(&"--strip-all")
                && !flags.contains(&"--discard-all")
                && !flags.contains(&"--retain-symbols-file");
            assert_eq!(files, usize::from(expected_file), "flags={flags:?}");
        }
        assert!(
            Command::new("ld")
                .arg(t.path("start.o"))
                .arg(t.path("node.o"))
                .arg("-o")
                .arg(t.path("gnu.out"))
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            Command::new(t.path("gnu.out")).status().unwrap().code(),
            Some(42)
        );
    }
}

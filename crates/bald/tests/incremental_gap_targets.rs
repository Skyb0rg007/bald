//! The additional target paths must patch ordinary edits and agree with a
//! scratch link. Code that the conservative PPC64 proof treats as opaque
//! must still fall back, rather than silently retaining stale instructions.
use std::path::Path;
use std::process::{Command, Output};

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}

fn compile(dir: &Path, triple: &str, data: i32, constant: i32) {
    let source = format!(
        "volatile int value = {data}; __attribute__((noinline)) int constant(int x) {{ return x + {constant}; }} int run(int x) {{ return value + constant(x); }}"
    );
    std::fs::write(dir.join("a.c"), source).unwrap();
    success(
        Command::new("clang")
            .args([
                "-target",
                triple,
                "-O1",
                "-c",
                "-fno-stack-protector",
                "-fno-pic",
                "-fno-pie",
            ])
            .arg(dir.join("a.c"))
            .arg("-o")
            .arg(dir.join("a.o"))
            .output()
            .unwrap(),
    );
}

fn link(dir: &Path, pe: bool, scratch: bool) -> String {
    let output = dir.join(if scratch { "scratch" } else { "out" });
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command.args(["--no-fork", "--stats"]);
    if pe {
        command
            .args([
                "/incremental",
                "/entry:run",
                "/subsystem:console",
                "/nodefaultlib",
            ])
            .arg(format!("/out:{}", output.display()));
    } else {
        command
            .args(["--incremental", "-e", "run", "-o"])
            .arg(output);
    }
    command.arg(dir.join("a.o"));
    if scratch {
        command.env("BALD_CACHE", "0");
    } else {
        command.env("BALD_CACHE", dir.join("cache"));
    }
    success(command.output().unwrap())
}

#[test]
fn additional_targets_patch_code_or_data_with_scratch_equivalence() {
    for (triple, pe, opaque_code) in [
        ("i386-linux-gnu", false, false),
        ("aarch64_be-linux-gnu", false, false),
        ("powerpc64le-linux-gnu", false, true),
        ("i686-pc-windows-msvc", true, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        compile(dir, triple, 11, 7);
        assert!(!link(dir, pe, false).contains("patch-link:"));
        for (edit, (data, constant)) in [(12, 7), (13, 7), (11, 7), (11, 8), (11, 7)]
            .into_iter()
            .enumerate()
        {
            compile(dir, triple, data, constant);
            let result = link(dir, pe, false);
            if !opaque_code || edit < 3 {
                assert!(result.contains("patch-link:"), "{triple}: {result}");
            } else {
                assert!(
                    result.contains("fell back to full link"),
                    "{triple}: {result}"
                );
            }
            link(dir, pe, true);
            // PE timestamps are zero by default, so these in-place paths
            // have the same complete image, including base relocations.
            assert_eq!(
                std::fs::read(dir.join("out")).unwrap(),
                std::fs::read(dir.join("scratch")).unwrap(),
                "{triple}"
            );
            assert!(link(dir, pe, false).contains("null-link:"), "{triple}");
        }
    }
}

#[test]
fn writable_data_edits_preserve_elf_icf_but_candidate_edits_recompute_it() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let compile = |value, other| {
        std::fs::write(dir.join("a.c"), format!(
            "volatile int value = {value}; int first(int x) {{return x+7;}} int second(int x) {{return x+{other};}} int (*volatile pointers[2])(int) = {{first,second}}; int run(int x) {{return value+pointers[0](x)+pointers[1](x);}}"
        )).unwrap();
        success(
            Command::new("clang")
                .args([
                    "-target",
                    "x86_64-linux-gnu",
                    "-O1",
                    "-c",
                    "-ffunction-sections",
                    "-fno-pic",
                    "-fno-pie",
                ])
                .arg(dir.join("a.c"))
                .arg("-o")
                .arg(dir.join("a.o"))
                .output()
                .unwrap(),
        );
    };
    let link = |scratch| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bald"));
        cmd.args([
            "--no-fork",
            "--stats",
            "--incremental",
            "--icf=all",
            "-e",
            "run",
            "-o",
        ])
        .arg(dir.join(if scratch { "scratch" } else { "out" }))
        .arg(dir.join("a.o"));
        if scratch {
            cmd.env("BALD_CACHE", "0");
        } else {
            cmd.env("BALD_CACHE", dir.join("cache"));
        }
        success(cmd.output().unwrap())
    };
    compile(11, 7);
    link(false);
    for (value, other, patch) in [
        (12, 7, true),
        (13, 7, true),
        (13, 8, false),
        (14, 8, true),
        (14, 7, false),
    ] {
        compile(value, other);
        let result = link(false);
        assert_eq!(result.contains("patch-link:"), patch, "{result}");
        link(true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch")).unwrap()
        );
        let symbols = Command::new("llvm-nm")
            .arg(dir.join("out"))
            .output()
            .unwrap();
        assert!(symbols.status.success());
        let symbols = String::from_utf8(symbols.stdout).unwrap();
        let address = |name| {
            symbols
                .lines()
                .find_map(|line| {
                    let words: Vec<_> = line.split_whitespace().collect();
                    (words.len() == 3 && words[2] == name).then(|| words[0])
                })
                .unwrap_or_else(|| panic!("missing {name}: {symbols}"))
        };
        // Folded symbols can be omitted from the symtab. Observe both live
        // relocation results, which must resolve to the same address only
        // while the functions have identical bodies.
        let bytes = std::fs::read(dir.join("out")).unwrap();
        let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
        let pointer = u64::from_str_radix(address("pointers"), 16).unwrap();
        let headers = u64_at(32) as usize;
        let stride = usize::from(u16_at(54));
        let at = (0..usize::from(u16_at(56)))
            .find_map(|i| {
                let h = headers + i * stride;
                let vma = u64_at(h + 16);
                (bytes[h..h + 4] == [1, 0, 0, 0]
                    && pointer >= vma
                    && pointer + 16 <= vma + u64_at(h + 32))
                .then(|| (u64_at(h + 8) + pointer - vma) as usize)
            })
            .unwrap();
        assert_eq!(u64_at(at) == u64_at(at + 8), other == 7);
        assert!(link(false).contains("null-link:"));
    }
}

//! A cancelled speculative batch must replay every live reference in GNU order.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::available;
use std::collections::HashSet;
use std::process::Command;

#[test]
fn contested_large_batch_replays_late_references_and_keeps_the_eager_weak_winner() {
    if !available("cc") || !available("ar") || !available("ld") || !available("llvm-nm") {
        return;
    }
    let mut t = TestDir::new();
    let mut root = String::from(
        ".text\n.globl _start\n_start: call entry; mov %eax,%edi; mov $60,%eax; syscall\n\
         .weak hook\nhook: mov $42,%eax; ret\n.data\n",
    );
    for member in 0..128 {
        for alias in 0..4 {
            root.push_str(&format!(".quad seed_{member}_{alias}\n"));
        }
    }
    let main = t.obj("main.s", &root, &[]);
    let decoys: Vec<_> = (0..2)
        .map(|i| {
            t.obj(
                &format!("decoy{i}.s"),
                &format!(".text\n.globl hook,decoy_{i}\nhook: mov $7,%eax; ret\ndecoy_{i}: ret\n"),
                &[],
            )
        })
        .collect();
    let first = t.path("libfirst.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&first).args(&decoys),
        "archive decoys",
    );
    let mut members = Vec::new();
    for member in 0..128 {
        let mut body = String::from(".data\n");
        for alias in 0..4 {
            body.push_str(&format!(
                ".globl seed_{member}_{alias}\nseed_{member}_{alias}:\n"
            ));
        }
        body.push_str(&format!(".quad hook\n.quad target_{member}\n"));
        if member == 0 {
            body.push_str(".text\n.globl entry\nentry: call hook; ret\n");
        }
        members.push(t.obj(&format!("seed{member}.s"), &body, &[]));
    }
    let seeds = t.path("libseeds.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&seeds).args(&members),
        "archive seeds",
    );
    let mut tail = String::from(".data\n");
    for member in 0..128 {
        tail.push_str(&format!(
            ".globl target_{member}\ntarget_{member}: .quad {member}\n"
        ));
    }
    let late = t.obj("late.s", &tail, &[]);
    let last = t.path("liblast.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&last).arg(&late),
        "archive late definitions",
    );
    let empty = t.obj("empty.s", ".text\n", &[]);
    let mut unused = String::from(".data\n");
    for index in 0..20_000 {
        unused.push_str(&format!(".globl unused_{index}\nunused_{index}: .byte 0\n"));
    }
    let unused = t.obj("unused.s", &unused, &[]);
    // Large definition counts select the partitioned table; repeated empty
    // eager inputs keep the existing member-majority shortcut disabled.
    output_ok(
        Command::new("ar").arg("rcs").arg(&first).arg(&unused),
        "archive unused definitions",
    );
    for eager_heavy in [false, true] {
        for (name, program, workers) in [
            ("gnu", std::path::PathBuf::from("ld"), None),
            ("one", bald_executable(), Some("1")),
            ("four", bald_executable(), Some("4")),
        ] {
            let image = t.path(name);
            let why = t.path(&format!("{name}.tsv"));
            let mut command = Command::new(program);
            if let Some(workers) = workers {
                command
                    .env("BALD_CACHE", "0")
                    .arg("--no-fork")
                    .arg(format!("--threads={workers}"));
                command.arg(format!("--why-extract={}", why.display()));
            }
            if eager_heavy {
                command.args(std::iter::repeat_n(&empty, 256));
            }
            output_ok(
                command
                    .arg(&main)
                    .arg(&first)
                    .arg(&seeds)
                    .arg(&last)
                    .arg("-o")
                    .arg(&image),
                "link complete replay",
            );
            assert_eq!(run(&image).status.code(), Some(42));
            let output = output_ok(Command::new("llvm-nm").arg(&image), "read final symbols");
            let text = String::from_utf8(output.stdout).unwrap();
            let symbols: HashSet<_> = text
                .lines()
                .filter_map(|line| line.split_whitespace().nth(2))
                .collect();
            for member in 0..128 {
                assert!(symbols.contains(format!("seed_{member}_3").as_str()));
                assert!(symbols.contains(format!("target_{member}").as_str()));
            }
            assert!(!symbols.contains("unused_19999"));
            for decoy in 0..2 {
                assert!(!symbols.contains(format!("decoy_{decoy}").as_str()));
            }
            if workers.is_some() {
                let report = std::fs::read_to_string(why).unwrap();
                assert_eq!(
                    report
                        .lines()
                        .filter(|line| line
                            .split('\t')
                            .nth(1)
                            .is_some_and(|member| member.contains("libseeds.a(")))
                        .count(),
                    128,
                    "{report}"
                );
                assert_eq!(
                    report
                        .lines()
                        .filter(|line| line
                            .split('\t')
                            .nth(1)
                            .is_some_and(|member| member.contains("liblast.a(")))
                        .count(),
                    1,
                    "{report}"
                );
            }
        }
    }
}

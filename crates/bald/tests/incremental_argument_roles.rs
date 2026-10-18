//! Option spellings used as operands must remain part of the cache identity.
#![cfg(not(windows))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_cache::assert_verdict;
use bald_test_support_elf::elf_harness::{link_image, x86_64_host};
use std::process::Command;

#[test]
fn option_spelled_entry_names_do_not_alias() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let entries = [
        "--stats",
        "--no-fork",
        "-plugin-opt=-fresolution=a.res",
        "-plugin-opt=-fresolution=b.res",
    ];
    let mut source = String::from(".text\n");
    for (i, entry) in entries.iter().enumerate() {
        source.push_str(&format!(
            ".globl \"{entry}\"\n\"{entry}\": mov ${},%edi; mov $60,%eax; syscall\n",
            41 + i
        ));
    }
    t.compile("entry.s", &source, &[]);
    for (i, entry) in entries.iter().chain(entries[..1].iter()).enumerate() {
        let exit = 41 + (i % entries.len()) as i32;
        let flags = ["--no-fork", "--stats", "-e", entry];
        let image = t.link_ok(&flags);
        assert_eq!(run(&image).status.code(), Some(exit));
        assert!(
            std::fs::read(image).unwrap()
                == link_image(&t, "scratch", &flags, &[("BALD_CACHE", "0")])
        );
        // Real statistics/fork switches remain absent from the key.
        t.link_ok(&["--no-fork", "-e", entry]);
        assert_verdict(&t.link(&flags).1, "null");
        assert_verdict(&t.link(&["--stats", "-e", entry]).1, "null");
        let mut repeated = vec!["--stats"; 8];
        repeated.extend(["--no-fork", "-e", entry]);
        assert_verdict(&t.link(&repeated).1, "null");
    }
}

#[test]
fn option_spelled_positional_files_cannot_disappear_from_a_link() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "entry.s",
        ".text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n",
        &[],
    );
    let object = t.obj(
        "extra.s",
        ".text\n.globl foo\nfoo: mov $42,%eax; ret\n",
        &[],
    );
    for token in [
        "--stats",
        "--no-fork",
        "-plugin-opt=-fresolution=temporary.res",
    ] {
        std::fs::copy(&object, t.path(token)).unwrap();
        let link = |extra: bool, fresh: bool| {
            let mut cmd = Command::new(bald_executable());
            cmd.current_dir(t.dir.path()).args([
                "--no-fork",
                "--stats",
                "-o",
                "out",
                "--",
                "entry.o",
            ]);
            if extra {
                cmd.arg(token);
            }
            cmd.env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    t.path("cache").into_os_string()
                },
            );
            cmd.output().unwrap()
        };
        assert!(link(true, false).status.success());
        assert!(!link(false, true).status.success());
        let output = link(false, false);
        assert!(
            !output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

//! Reordering live import references changes traversal, not the import set.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, run, tools};
use std::process::Command;
fn guid(path: &std::path::Path) -> String {
    let text = run(Command::new("llvm-readobj")
        .arg("--coff-debug-directory")
        .arg(path));
    text.lines()
        .find(|line| line.contains("PDBGUID:"))
        .unwrap()
        .trim()
        .to_owned()
}
#[test]
fn reordered_import_roots_keep_the_native_guid_equal_to_a_fresh_link() {
    if !tools() || !has("llvm-dlltool") || !has("llvm-readobj") {
        return;
    }
    for (triple, emulation, dll_machine, pointer, decorate) in [
        (
            "x86_64-w64-windows-gnu",
            "i386pep",
            "i386:x86-64",
            ".quad",
            "",
        ),
        ("i686-w64-windows-gnu", "i386pe", "i386", ".long", "_"),
        ("aarch64-pc-windows-msvc", "arm64pe", "arm64", ".quad", ""),
    ] {
        let t = P::new();
        let compile = |name: &str, source: String| {
            std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
            run(Command::new("clang")
                .args(["-target", triple, "-c"])
                .arg(t.path(&format!("{name}.s")))
                .arg("-o")
                .arg(t.path(&format!("{name}.obj"))));
        };
        for name in ["first", "second"] {
            std::fs::write(
                t.path(&format!("{name}.def")),
                format!("LIBRARY {name}.dll\nEXPORTS\nvalue_{name} DATA\n"),
            )
            .unwrap();
            run(Command::new("llvm-dlltool")
                .args(["-m", dll_machine, "-d"])
                .arg(t.path(&format!("{name}.def")))
                .arg("-l")
                .arg(t.path(&format!("{name}.lib"))));
        }
        compile("stable", ".data\n.zero 65536\n".into());
        for (step, names) in [
            vec!["first", "second"],
            vec!["second", "first"],
            vec!["first"],
            vec!["first", "second"],
            vec!["second", "first"],
            vec!["second", "first"],
        ]
        .into_iter()
        .enumerate()
        {
            let body = names
                .iter()
                .map(|name| format!("{pointer} {decorate}value_{name}+12\n"))
                .collect::<String>();
            compile(
                "input",
                format!(
                    ".text\n.globl entry,_pei386_runtime_relocator\nentry:\n_pei386_runtime_relocator: ret\n.data\n{body}.long {step}\n"
                ),
            );
            let link = |fresh: bool| {
                let mut command = Command::new(bald_executable());
                command
                    .args([
                        "--no-fork",
                        "--threads=1",
                        "--stats",
                        "--enable-auto-import",
                        "--build-id",
                        "--incremental",
                        "-m",
                        emulation,
                        "-e",
                        "entry",
                        "--subsystem",
                        "console",
                        "/nodefaultlib",
                        "/opt:noref",
                        "/safeseh:no",
                    ])
                    .arg(t.path("input.obj"))
                    .arg(t.path("stable.obj"))
                    .arg(t.path("first.lib"))
                    .arg(t.path("second.lib"))
                    .arg("-o")
                    .arg(t.path(if fresh { "fresh.exe" } else { "warm.exe" }))
                    .env(
                        "BALD_CACHE",
                        if fresh {
                            t.path("disabled-unused")
                        } else {
                            t.path("cache")
                        },
                    );
                if fresh {
                    command.env("BALD_CACHE", "0");
                }
                let output = command.output().unwrap();
                let log = String::from_utf8_lossy(&output.stderr).into_owned();
                assert!(output.status.success(), "{triple} step={step}: {log}");
                log
            };
            let log = link(false);
            link(true);
            if matches!(step, 1 | 4 | 5) {
                assert!(log.contains("patch-link:"), "{triple} step={step}: {log}");
            }
            assert_eq!(
                guid(&t.path("warm.exe")),
                guid(&t.path("fresh.exe")),
                "{triple} step={step}: stale import ordering in GUID"
            );
        }
    }
}

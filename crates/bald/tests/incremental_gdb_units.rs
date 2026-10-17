//! An edited CU must not re-decode all unchanged CUs' ranges and public names.
use std::path::Path;
use std::process::Command;
fn checked(cmd: &mut Command) -> String {
    let out = cmd.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stderr).unwrap()
}
fn compile(dir: &Path, triple: &str, dwarf: &str, name: &str, source: &str) {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        triple,
        "-O1",
        "-g",
        dwarf,
        "-ggnu-pubnames",
        "-c",
        &format!("{name}.c"),
        "-o",
        &format!("{name}.o"),
    ]));
}
fn link(dir: &Path, fresh: bool, edited_first: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--incremental",
                "--gdb-index",
                "--build-id=none",
                "-e",
                "entry",
                if edited_first { "edit.o" } else { "fixed0.o" },
                if edited_first { "fixed0.o" } else { "fixed1.o" },
                if edited_first { "fixed1.o" } else { "edit.o" },
                "-o",
                if fresh { "scratch/out" } else { "out" },
            ])
            .env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            ),
    )
}
fn run(triple: &str, dwarf: &str, edited_first: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        triple,
        dwarf,
        "fixed0",
        "int fixed1(void); int change(void); int entry(void){return fixed1()+change();}",
    );
    compile(dir, triple, dwarf, "fixed1", "int fixed1(void){return 7;}");
    for (step, value) in [3, 4, 40000, 3, 5].into_iter().enumerate() {
        compile(
            dir,
            triple,
            dwarf,
            "edit",
            &format!("int change(void){{const int n={value};return n;}}"),
        );
        let log = link(dir, false, edited_first);
        if step > 0 && !log.contains("incremental debug-index: reused 1 groups, rebuilt 0 groups") {
            for phase in ["debug-cu-ranges", "debug-cu-symbols"] {
                let prefix = format!("incremental {phase}: reused ");
                let count: usize = log
                    .lines()
                    .find_map(|line| line.split(&prefix).nth(1))
                    .and_then(|line| line.split_whitespace().next())
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
                assert!(count >= 2, "{triple} {dwarf} step={step}: {log}");
            }
        }
        link(dir, true, edited_first);
        assert!(
            std::fs::read(dir.join("out")).unwrap()
                == std::fs::read(dir.join("scratch/out")).unwrap(),
            "fresh image differs: {triple} {dwarf} {step}"
        );
    }
}
#[test]
fn x64_dwarf4() {
    run("x86_64-linux-gnu", "-gdwarf-4", false);
}
#[test]
fn x64_dwarf5() {
    run("x86_64-linux-gnu", "-gdwarf-5", false);
}
#[test]
fn arm64_dwarf4() {
    run("aarch64-linux-gnu", "-gdwarf-4", false);
}
#[test]
fn arm64_dwarf5() {
    run("aarch64-linux-gnu", "-gdwarf-5", false);
}
#[test]
fn i386_dwarf4() {
    run("i386-linux-gnu", "-gdwarf-4", false);
}
#[test]
fn arm64be_dwarf4() {
    run("aarch64_be-linux-gnu", "-gdwarf-4", false);
}

#[test]
fn pubnames_rebind_after_an_earlier_unit_grows() {
    run("x86_64-linux-gnu", "-gdwarf-4", true);
}

#[test]
fn cached_public_names_follow_current_cu_indices_after_insertion_and_removal() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        "x86_64-linux-gnu",
        "-gdwarf-4",
        "fixed0",
        "int fixed1(void); int change(void); int entry(void){return fixed1()+change();}",
    );
    compile(
        dir,
        "x86_64-linux-gnu",
        "-gdwarf-4",
        "fixed1",
        "int fixed1(void){return 7;}",
    );
    compile(
        dir,
        "x86_64-linux-gnu",
        "-gdwarf-4",
        "part",
        "int change(void){return 3;}",
    );
    compile(
        dir,
        "x86_64-linux-gnu",
        "-gdwarf-4",
        "extra",
        "int extra_unit(void){return 11;}",
    );
    for (step, insert) in [false, true, false].into_iter().enumerate() {
        if insert {
            checked(
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .current_dir(dir)
                    .args([
                        "--no-fork",
                        "--threads=1",
                        "-r",
                        "--build-id=none",
                        "part.o",
                        "extra.o",
                        "-o",
                        "edit.o",
                    ])
                    .env("BALD_CACHE", "0"),
            );
        } else {
            std::fs::copy(dir.join("part.o"), dir.join("edit.o")).unwrap();
        }
        let log = link(dir, false, true);
        if step > 0 && !log.contains("incremental debug-index: reused 1 groups, rebuilt 0 groups") {
            let count: usize = log
                .lines()
                .find_map(|line| line.split("incremental debug-cu-symbols: reused ").nth(1))
                .and_then(|line| line.split_whitespace().next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            assert!(count >= 2, "{log}");
        }
        link(dir, true, true);
        assert!(
            std::fs::read(dir.join("out")).unwrap()
                == std::fs::read(dir.join("scratch/out")).unwrap(),
            "CU insertion changed the current index"
        );
    }
}

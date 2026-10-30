//! Name-index edits rebuild current lookup tables; timestamp-only hits still reuse.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn debug_name_refusals_rebuild_current_names_and_keep_timestamp_nulls() {
    for (incremental, threads) in [(false, 1), (true, 1), (false, 4), (true, 4)] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: call answer\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        let compile = |name: &str, source: &str| {
            std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
            checked(Command::new("clang").current_dir(dir).args([
                "-g",
                "-gdwarf-5",
                "-gpubnames",
                "-O0",
                "-fno-pic",
                "-fno-stack-protector",
                "-ffunction-sections",
                "-fno-asynchronous-unwind-tables",
                "-fno-unwind-tables",
                "-c",
                &format!("{name}.c"),
                "-o",
                &format!("{name}.o"),
            ]));
        };
        compile(
            "other",
            "struct SupportMarker { int lane; }; int other(void) { struct SupportMarker m = {2}; return m.lane; }\n",
        );
        let link = |cold| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" });
            if incremental {
                command.arg("--incremental");
            }
            checked(command.arg(format!("--threads={threads}")).args([
                "--no-fork",
                "--stats",
                "--debug-names",
                "--build-id=none",
                "-e",
                "entry",
                "entry.o",
                "other.o",
                "edit.o",
                "-o",
                if cold { "fresh" } else { "out" },
            ]))
        };
        let lookup = |name: &str| {
            let out = Command::new("llvm-dwarfdump")
                .current_dir(dir)
                .arg(format!("--find={name}"))
                .arg("out")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };
        for (step, name, value, old) in [
            (0, "before", 11, None),
            (1, "afterr", 19, Some("before")),
            (2, "before", 11, Some("afterr")),
        ] {
            compile(
                "edit",
                &format!(
                    "int other(void); int {name}(void) {{ return {value}; }} int answer(void) {{ return {name}() + other(); }}\n"
                ),
            );
            let log = link(false);
            if step != 0 {
                assert!(
                    !log.contains("null-link") && !log.contains("patch-link"),
                    "{log}"
                );
            }
            assert_eq!(
                Command::new(dir.join("out")).status().unwrap().code(),
                Some(value + 2)
            );
            checked(
                Command::new("llvm-dwarfdump")
                    .current_dir(dir)
                    .args(["--verify", "out"]),
            );
            let names = Command::new("llvm-dwarfdump")
                .current_dir(dir)
                .args(["--debug-names", "out"])
                .output()
                .unwrap();
            assert!(names.status.success());
            let names = String::from_utf8(names.stdout).unwrap();
            assert_eq!(names.matches("Name Index @").count(), 1, "{names}");
            assert!(names.contains("CU count: 2"), "{names}");
            assert!(lookup(name).contains("DW_TAG_subprogram"));
            if let Some(old) = old {
                assert!(!lookup(old).contains("DW_TAG_"));
            }
            let expected = std::fs::read(dir.join("out")).unwrap();
            link(true);
            assert_eq!(expected, std::fs::read(dir.join("fresh")).unwrap());
            assert!(link(false).contains("null-link"));
            for object in ["entry.o", "other.o", "edit.o"] {
                let path = dir.join(object);
                let bytes = std::fs::read(&path).unwrap();
                std::fs::write(path, bytes).unwrap();
            }
            assert!(link(false).contains("null-link"));
            assert_eq!(expected, std::fs::read(dir.join("out")).unwrap());
        }
    }
}

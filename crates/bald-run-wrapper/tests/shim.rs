#![cfg(target_os = "linux")]

use std::process::{Command, Output};
use tempfile::TempDir;

const SHIM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bald-wrapper.so"));

struct Probe {
    dir: TempDir,
}

impl Probe {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("wrapper.so"), SHIM).unwrap();
        let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let output = Command::new(compiler)
            .args(["--edition=2024", "-o"])
            .arg(dir.path().join("probe"))
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/probe.rs"
            ))
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        Self { dir }
    }

    fn run(&self, mode: &str, path: &str) -> Output {
        Command::new(self.dir.path().join("probe"))
            .args([mode, path])
            .env("LD_PRELOAD", self.dir.path().join("wrapper.so"))
            .env("BALD_PATH", self.dir.path().join("probe"))
            .env("WRAPPER_TEST_ENV", "inherited")
            .env_remove("BALD_WRAPPER_DEBUG")
            .output()
            .unwrap()
    }
}

#[test]
fn exec_and_spawn_preserve_arguments_and_environments() {
    let probe = Probe::new();
    for mode in [
        "execve",
        "execvpe",
        "execv",
        "execvp",
        "execl",
        "execlp",
        "execle",
        "posix_spawn",
        "posix_spawnp",
    ] {
        let output = probe.run(mode, "/missing/toolchain/aarch64-linux-gnu-ld.bfd");
        assert!(output.status.success(), "{mode}: {output:?}");
        let env = if matches!(
            mode,
            "execve" | "execvpe" | "execle" | "posix_spawn" | "posix_spawnp"
        ) {
            "explicit"
        } else {
            "inherited"
        };
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("receiver|a|b|c|d|e|f|g|h|i|j|{env}\n"),
            "{mode}"
        );
    }
    for name in [
        "ld",
        "ld.bfd",
        "ld.gold",
        "ld.lld",
        "ld.mold",
        "riscv64-linux-gnu-ld",
    ] {
        assert!(probe.run("execvp", name).status.success(), "{name}");
    }
}

#[test]
fn failed_exec_preserves_errno_and_non_linker_paths() {
    let probe = Probe::new();
    for mode in [
        "execve", "execvpe", "execv", "execvp", "execl", "execlp", "execle",
    ] {
        for path in [
            "/missing/non-linker",
            "/missing/old",
            "/missing/-ld",
            "/missing/ld.so",
        ] {
            let output = probe.run(mode, path);
            assert!(output.status.success(), "{mode}: {output:?}");
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                "errno=2\n",
                "{mode}: {path}"
            );
        }
    }
    let output = probe.run("execl-empty", "/bin/true");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty());
}

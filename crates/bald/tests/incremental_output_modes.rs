//! Null links must honor the mode a fresh invocation would create.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_incremental::{checked, compile};
use std::os::unix::{fs::PermissionsExt as _, process::CommandExt as _};
use std::process::Command;

fn modes(triple: &str, flags: &[&str], regular: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, triple, "input", "int entry(void){return 42;}", true);
    let link = |mask: u32, fresh| {
        let output = if fresh { "scratch" } else { "out" };
        let mut command = Command::new(bald_executable());
        command
            .current_dir(dir)
            .args(flags)
            .args(["--stats"])
            .args(["input.o", "-o", output])
            .env("BALD_CACHE", if fresh { "0" } else { "cache" });
        if !triple.starts_with("wasm") {
            command.arg("--no-fork");
        }
        // SAFETY: umask is async-signal-safe and runs only in the child.
        unsafe {
            command.pre_exec(move || {
                libc::umask(mask as libc::mode_t);
                Ok(())
            });
        }
        let log = checked(&mut command);
        let mode = std::fs::metadata(dir.join(output))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, (if regular { 0o666 } else { 0o777 }) & !mask);
        log
    };
    for mask in [0o022, 0o077, 0o027, 0o022] {
        link(mask, false);
        assert!(link(mask, false).contains("null-link:"));
        link(mask, true);
    }
}
#[test]
fn elf_null_links_follow_umask() {
    modes("x86_64-linux-gnu", &["--incremental", "-e", "entry"], false);
    modes("x86_64-linux-gnu", &["--incremental", "-r"], true);
}
#[test]
fn macho_null_links_follow_umask() {
    modes(
        "arm64-apple-macos11",
        &[
            "--incremental",
            "-dylib",
            "-install_name",
            "/modes",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11",
            "11",
        ],
        false,
    );
    modes(
        "arm64-apple-macos11",
        &[
            "--incremental",
            "-r",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11",
            "11",
        ],
        true,
    );
}
#[test]
fn pe_null_links_follow_umask() {
    modes(
        "x86_64-pc-windows-msvc",
        &[
            "/incremental",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            "/timestamp:0",
        ],
        false,
    );
}
#[test]
fn wasm_null_links_follow_umask() {
    modes(
        "wasm32",
        &["--wasm", "--incremental", "--no-entry", "--export=entry"],
        false,
    );
}

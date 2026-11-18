#![cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
use bald_link_api::LinkOptions;
use std::process::Command;

#[test]
fn embedded_calls_match_bytes_in_every_environment_locale() {
    const CHILD: &str = "BALD_EMBEDDED_LOCALE_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "embedded_calls_match_bytes_in_every_environment_locale", "--test-threads=1"])
            .env(CHILD, "1")
            .env("BALD_CACHE", "off")
            .env_remove("LDEMULATION")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("input.s");
    let object = directory.path().join("input.o");
    let script = directory.path().join("version.map");
    let output = directory.path().join("out.so");
    std::fs::write(&source, ".text\n.globl \"fé\"\n\"fé\": ret\n").unwrap();
    std::fs::write(&script, "V { global: f?; local: *; };\n").unwrap();
    assert!(
        Command::new("clang")
            .args(["-c", "--target=x86_64-linux-gnu"])
            .arg(source)
            .arg("-o")
            .arg(&object)
            .status()
            .unwrap()
            .success()
    );
    let options = LinkOptions::default().with_program("ld").with_max_threads(std::num::NonZeroUsize::new(2).unwrap());
    let args = [
        "-shared",
        "--version-script",
        script.to_str().unwrap(),
        object.to_str().unwrap(),
        "-o",
        output.to_str().unwrap(),
    ];
    for locale in ["C.UTF-8", "C", "C.UTF-8"] {
        // Each synchronous call has joined its workers before the next update;
        // the child has one test thread and no other environment readers.
        unsafe {
            std::env::set_var("LC_ALL", locale);
        }
        bald_elf_lib::link(&args, &options).unwrap();
        let symbols = Command::new("llvm-nm").args(["--dynamic", "--defined-only"]).arg(&output).output().unwrap();
        assert!(symbols.status.success());
        assert!(!String::from_utf8_lossy(&symbols.stdout).contains("fé"), "{locale}");
    }
}

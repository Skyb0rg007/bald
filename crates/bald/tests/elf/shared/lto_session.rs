//! The isolated plugin must claim once, keep outputs alive and preserve diagnostics.
use super::*;

#[test]
fn lto_plugin_claim_and_codegen_share_one_isolated_session() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let source = t.path("session.c");
    std::fs::write(&source, include_str!("lto_session.c")).unwrap();
    let plugin = t.path("session.so");
    output_ok(
        Command::new("cc").args(["-shared", "-fPIC", "-Wall", "-Werror"]).arg(source).arg("-o").arg(&plugin),
        "plugin",
    );
    let native = compile_with(
        &t,
        "cc",
        &["-fno-stack-protector", "-fno-pie"],
        "native.c",
        "void _start(void) { __asm__ volatile(\"mov $42,%edi; mov $60,%eax; syscall\"); __builtin_unreachable(); }",
    );
    // The generated path deliberately contains a native byte that cannot pass
    // through UTF-8 lossily. Only the worker's cleanup may remove this file.
    #[cfg(unix)]
    let generated = {
        use std::os::unix::ffi::OsStrExt;
        t.dir.path().join(std::ffi::OsStr::from_bytes(b"generated-\xff.o"))
    };
    #[cfg(not(unix))]
    let generated = t.path("generated.o");
    std::fs::copy(&native, &generated).unwrap();
    let ir = t.path("input.bc");
    std::fs::write(&ir, b"BC\xc0\xde").unwrap();
    let exe = t.path("out");
    let child = Command::new(bald_executable())
        .args(["--no-fork", "--entry=_start", "--plugin"])
        .arg(&plugin)
        .arg(&ir)
        .arg("-o")
        .arg(&exe)
        .env("BALD_TEST_PLUGIN_NATIVE", &generated)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let linker_pid = child.id();
    let output = child.wait_with_output().unwrap();
    assert_success(&output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 4, "{stdout}");
    let mut worker = None;
    for (line, event) in lines.iter().zip(["load", "claim", "finish", "cleanup"]) {
        let (actual, pid) = line.split_once(' ').unwrap();
        assert_eq!(actual, event);
        let pid: u32 = pid.parse().unwrap();
        assert_ne!(pid, linker_pid);
        assert_eq!(*worker.get_or_insert(pid), pid);
    }
    assert!(!generated.exists(), "worker cleanup did not run");
    assert_eq!(run(&exe).status.code(), Some(42));
    if Command::new("clang").arg("--version").output().is_ok_and(|output| output.status.success()) {
        // Real symbol tables bypass opaque reconstruction and exercise batching.
        // Even an unchanged custom plugin runs again: its environment, side
        // outputs and cleanup are outside the known compiler cache contract.
        let first_ir = compile_with(&t, "clang", &["-O1", "-flto"], "first-ir.c", "void _start(void) {}");
        let second_ir = compile_with(&t, "clang", &["-O1", "-flto"], "second-ir.c", "int unused(void) { return 0; }");
        for fail_second in [false, false, true] {
            std::fs::copy(&native, &generated).unwrap();
            let mut command = Command::new(bald_executable());
            command
                .args(["--no-fork", "--threads=4", "--entry=_start", "--plugin"])
                .arg(&plugin)
                .args([&first_ir, &second_ir])
                .arg("-o")
                .arg(&exe)
                .env("BALD_TEST_PLUGIN_NATIVE", &generated);
            if fail_second {
                command.env("BALD_TEST_PLUGIN_FAIL_SECOND", "1");
            }
            let output = command.output().unwrap();
            if fail_second {
                assert!(
                    !output.status.success(),
                    "custom plugin ignored changed environment: {}\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            } else {
                assert_success(&output);
                assert_eq!(run(&exe).status.code(), Some(42));
            }
            let stdout = String::from_utf8(output.stdout).unwrap();
            for (event, count) in [("load ", 1), ("claim ", 2), ("cleanup ", 1)] {
                assert_eq!(stdout.lines().filter(|line| line.starts_with(event)).count(), count, "{stdout}");
            }
            assert!(!generated.exists(), "batch failure did not clean generated files");
        }
    } else {
        eprintln!("skipping: Clang unavailable for batched plugin claims");
    }
    // The prestarted session is consumed by a plugin that declines the input;
    // the second plugin must then use the late exec path with independent state.
    std::fs::copy(&native, &generated).unwrap();
    let second = t.path("second.so");
    std::fs::copy(&plugin, &second).unwrap();
    let output = Command::new(bald_executable())
        .args(["--no-fork", "--threads=4", "--entry=_start", "--plugin"])
        .arg(&plugin)
        .args(["--plugin-opt=decline", "--plugin"])
        .arg(&second)
        .arg(&ir)
        .arg("-o")
        .arg(&exe)
        .env("BALD_TEST_PLUGIN_NATIVE", &generated)
        .output()
        .unwrap();
    assert_success(&output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let loads: Vec<_> = stdout.lines().filter_map(|line| line.strip_prefix("load ")).collect();
    assert_eq!(loads.len(), 2, "{stdout}");
    assert_ne!(loads[0], loads[1]);
    assert_eq!(stdout.lines().filter(|line| line.starts_with("claim ")).count(), 2, "{stdout}");
    assert_eq!(stdout.lines().filter(|line| line.starts_with("cleanup ")).count(), 2, "{stdout}");
    assert!(!generated.exists());
    assert_eq!(run(&exe).status.code(), Some(42));
    for failure in ["BALD_TEST_PLUGIN_FAIL_CLAIM", "BALD_TEST_PLUGIN_FAIL_FINISH"] {
        std::fs::copy(&native, &generated).unwrap();
        let output = Command::new(bald_executable())
            .args(["--no-fork", "--entry=_start", "--plugin"])
            .arg(&plugin)
            .arg(&ir)
            .arg("-o")
            .arg(t.path("failed"))
            .env("BALD_TEST_PLUGIN_NATIVE", &generated)
            .env(failure, "1")
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("LTO plugin"));
        assert!(!generated.exists(), "failure did not clean generated files: {failure}");
    }
}

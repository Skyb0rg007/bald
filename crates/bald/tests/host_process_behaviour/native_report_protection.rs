use bald_test_support_base::bald_executable;
use bald_test_support_host_tools::have;
use std::path::Path;
use std::process::Command;

fn compile(dir: &Path, target: &str, name: &str) {
    let result =
        Command::new("clang").current_dir(dir).args(["-target", target, "-c", "entry.s", "-o", name]).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
}

fn refuses(dir: &Path, args: &[&str], input: &str) {
    let before = std::fs::read(dir.join(input)).unwrap();
    let output = Command::new(bald_executable()).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("would replace input"), "{args:?}: {stderr}");
    assert_eq!(std::fs::read(dir.join(input)).unwrap(), before, "{args:?}");
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), b"previous output", "{args:?}");
}

#[test]
fn native_report_paths_cannot_replace_objects() {
    if !have(&["clang"]) {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::write(dir.join("entry.s"), ".text\n.globl _start\n_start: ret\n").unwrap();
    std::fs::write(dir.join("out"), b"previous output").unwrap();
    compile(dir, "x86_64-linux-gnu", "elf.o");
    for flag in ["-Map", "--dependency-file", "--reproduce", "--time-trace"] {
        refuses(dir, &["-flavor", "ld.bfd", "elf.o", "-o", "out", &format!("{flag}=./elf.o")], "elf.o");
    }
    compile(dir, "arm64-apple-macos14", "macho.o");
    refuses(
        dir,
        &[
            "-flavor",
            "darwin",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "14.0",
            "14.0",
            "-static",
            "-e",
            "_start",
            "macho.o",
            "-o",
            "out",
            "-map",
            "macho.o",
        ],
        "macho.o",
    );
    compile(dir, "x86_64-pc-windows-msvc", "pe.obj");
    refuses(
        dir,
        &[
            "-flavor",
            "link",
            "/machine:x64",
            "/entry:_start",
            "/subsystem:console",
            "/out:out",
            "/map:pe.obj",
            "pe.obj",
        ],
        "pe.obj",
    );
    refuses(
        dir,
        &[
            "-flavor",
            "link",
            "/machine:x64",
            "/entry:_start",
            "/subsystem:console",
            "/debug",
            "/out:out",
            "/pdb:pe.obj",
            "pe.obj",
        ],
        "pe.obj",
    );
}

#[test]
fn native_reports_protect_resolved_libraries_and_failed_link_inputs() {
    if !have(&["clang", "llvm-ar"]) {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::write(dir.join("entry.s"), ".text\n.globl _start\n_start: ret\n").unwrap();
    std::fs::write(dir.join("out"), b"previous output").unwrap();
    compile(dir, "x86_64-linux-gnu", "elf.o");
    let archive = Command::new("llvm-ar").current_dir(dir).args(["rcsT", "libentry.a", "elf.o"]).output().unwrap();
    assert!(archive.status.success(), "{}", String::from_utf8_lossy(&archive.stderr));
    for path in ["libentry.a", "elf.o"] {
        refuses(
            dir,
            &[
                "-flavor",
                "ld.bfd",
                "-m",
                "elf_x86_64",
                "-L.",
                "--whole-archive",
                "-lentry",
                "-o",
                "out",
                &format!("-Map={path}"),
            ],
            path,
        );
    }
    #[cfg(unix)]
    {
        let args = [
            "-flavor",
            "ld.lld",
            "--cache=cache",
            "--stats",
            "-m",
            "elf_x86_64",
            "-L.",
            "--whole-archive",
            "-lentry",
            "-o",
            "cached",
            "-Map=cached.map",
        ];
        let run = || Command::new(bald_executable()).current_dir(dir).args(args).output().unwrap();
        let cold = run();
        assert!(cold.status.success(), "{}", String::from_utf8_lossy(&cold.stderr));
        let warm = run();
        let stderr = String::from_utf8_lossy(&warm.stderr);
        assert!(warm.status.success() && stderr.contains("null-link:"), "{stderr}");
        let input = std::fs::read(dir.join("elf.o")).unwrap();
        let image = std::fs::read(dir.join("cached")).unwrap();
        std::fs::remove_file(dir.join("cached.map")).unwrap();
        std::os::unix::fs::symlink("elf.o", dir.join("cached.map")).unwrap();
        let rejected = run();
        let stderr = String::from_utf8_lossy(&rejected.stderr);
        assert!(!rejected.status.success() && stderr.contains("would replace input"), "{stderr}");
        assert_eq!(std::fs::read(dir.join("elf.o")).unwrap(), input);
        assert_eq!(std::fs::read(dir.join("cached")).unwrap(), image);
        assert_eq!(std::fs::read_link(dir.join("cached.map")).unwrap(), Path::new("elf.o"));

        let mut args = vec!["-flavor", "ld.bfd", "-r", "--allow-multiple-definition", "-o", "out", "-Map=elf.o"];
        std::os::unix::fs::symlink("elf.o", dir.join("source-alias.o")).unwrap();
        args.push("source-alias.o");
        let names: Vec<_> = (0..40).map(|i| format!("extra-{i}.o")).collect();
        for name in &names {
            std::fs::copy(dir.join("elf.o"), dir.join(name)).unwrap();
            args.push(name);
        }
        refuses(dir, &args, "elf.o");
    }
    refuses(dir, &["-flavor", "ld.lld", "elf.o", "missing.o", "-o", "out", "--reproduce=elf.o"], "elf.o");
}

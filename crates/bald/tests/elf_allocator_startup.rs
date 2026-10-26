#![cfg(all(
    target_os = "linux",
    target_env = "gnu",
    target_arch = "x86_64",
    not(target_feature = "crt-static")
))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn allocator_startup_honors_explicit_commit_overrides() {
    if !available("strace") {
        eprintln!("skipping: strace is unavailable");
        return;
    }
    let t = TestDir::new();
    for forced in ["0", "1"] {
        let trace = t.path("allocator.trace");
        let mut command = Command::new("strace");
        command
            .args(["-f", "-e", "trace=madvise", "-o"])
            .arg(&trace)
            .arg(bald_executable())
            .arg("--version");
        for (key, _) in std::env::vars_os() {
            if key
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("MIMALLOC_")
            {
                command.env_remove(key);
            }
        }
        command
            .env("MIMALLOC_ALLOW_THP", "1")
            .env("MIMALLOC_ALLOW_LARGE_OS_PAGES", "0");
        command.env("MIMALLOC_ARENA_EAGER_COMMIT", forced);
        let output = command.output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() && error.contains("Operation not permitted") {
            eprintln!("skipping: ptrace is unavailable");
            return;
        }
        assert!(output.status.success(), "{error}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("bald"));
        let advice = std::fs::read_to_string(&trace).unwrap();
        assert_eq!(
            advice.contains("MADV_HUGEPAGE"),
            forced == "1",
            "forced={forced:?}: {advice}"
        );
    }
}

#[test]
fn bulk_link_restores_initial_heap_advice_unless_explicitly_disabled() {
    if !available("strace") || !available("as") || !available("ar") {
        eprintln!("skipping: strace, assembler or archiver is unavailable");
        return;
    }
    let t = TestDir::new();
    for (name, source) in [
        (
            "start",
            ".text\n.globl _start\n_start:\nmov $60,%rax\nmov $42,%rdi\nsyscall\n",
        ),
        ("pad", ".section .debug_blob,\"\",@progbits\n.zero 524288\n"),
        ("tiny", ".section .debug_blob,\"\",@progbits\n.byte 0\n"),
        (
            "big",
            ".section .debug_blob,\"\",@progbits\n.zero 16777216\n",
        ),
    ] {
        let assembly = t.path(&format!("{name}.s"));
        std::fs::write(&assembly, source).unwrap();
        assert!(
            Command::new("as")
                .arg(&assembly)
                .arg("-o")
                .arg(t.path(&format!("{name}.o")))
                .status()
                .unwrap()
                .success()
        );
    }
    let mut dense =
        String::from(".text\n.globl _start\n_start:\nmov $60,%rax\nmov $42,%rdi\nsyscall\n");
    for section in 0..8_192 {
        use std::fmt::Write as _;
        writeln!(dense, ".section .dense_{section},\"\",@progbits\n.byte 0").unwrap();
    }
    std::fs::write(t.path("dense.s"), dense).unwrap();
    assert!(
        Command::new("as")
            .arg(t.path("dense.s"))
            .arg("-o")
            .arg(t.path("dense.o"))
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("ar")
            .arg("rcs")
            .arg(t.path("libbulk.a"))
            .arg(t.path("big.o"))
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(
        t.path("input.ld"),
        format!("INPUT({})\n", t.path("big.o").display()),
    )
    .unwrap();
    for kind in [
        "fan-in",
        "dense",
        "library",
        "late-large",
        "large-pair",
        "small",
        "script",
        "small-three",
        "script-three",
        "dense-three",
        "late-dense-three",
        "large-three",
    ] {
        for forced in [
            None,
            Some("MIMALLOC_ARENA_EAGER_COMMIT"),
            Some("MIMALLOC_EAGER_REGION_COMMIT"),
            Some("MIMALLOC_ALLOW_THP"),
            Some("mimalloc_arena_eager_commit"),
            Some("mimalloc_eager_region_commit"),
            Some("mImAlLoC_aLlOw_ThP"),
        ] {
            let trace = t.path("bulk.trace");
            let binary = t.path("bulk.out");
            let mut command = Command::new("strace");
            command
                .args(["-f", "-e", "trace=madvise,clone,clone3", "-o"])
                .arg(&trace)
                .arg(bald_executable());
            if kind.ends_with("three") || matches!(kind, "small" | "script") {
                command.arg("--threads=4");
            }
            if kind == "dense" || kind == "dense-three" {
                command.arg(t.path("dense.o")).arg(t.path("pad.o"));
                if kind == "dense-three" {
                    command.arg(t.path("tiny.o"));
                }
            } else if kind == "late-dense-three" {
                command
                    .arg(t.path("tiny.o"))
                    .arg(t.path("pad.o"))
                    .arg(t.path("dense.o"));
            } else {
                command.arg(t.path("start.o"));
                // A fully priced fan-in over 16 MiB exercises the existing large-link census.
                if kind.starts_with("small") || kind.starts_with("script") {
                    command.arg(t.path(if kind.starts_with("small") {
                        "pad.o"
                    } else {
                        "input.ld"
                    }));
                    if kind.ends_with("three") {
                        command.arg(t.path("tiny.o"));
                    }
                } else if kind == "large-pair" || kind == "large-three" {
                    command.arg(t.path("big.o"));
                    if kind == "large-three" {
                        command.arg(t.path("tiny.o"));
                    }
                } else if kind == "library" {
                    command.arg("-L").arg(t.path("")).arg("-lbulk");
                } else {
                    for _ in 0..64 {
                        command.arg(t.path(if kind == "late-large" {
                            "tiny.o"
                        } else {
                            "pad.o"
                        }));
                    }
                    if kind == "late-large" {
                        command.arg(t.path("big.o")).arg("--threads=4");
                    }
                }
            }
            command.arg("-o").arg(&binary).env("BALD_CACHE", "0");
            for (key, _) in std::env::vars_os() {
                if key
                    .to_string_lossy()
                    .to_ascii_uppercase()
                    .starts_with("MIMALLOC_")
                {
                    command.env_remove(key);
                }
            }
            command.env("MIMALLOC_ALLOW_LARGE_OS_PAGES", "0");
            if let Some(value) = forced {
                command.env(value, "0");
            }
            let output = command.output().unwrap();
            let error = String::from_utf8_lossy(&output.stderr);
            if !output.status.success() && error.contains("Operation not permitted") {
                eprintln!("skipping: ptrace is unavailable");
                return;
            }
            assert!(output.status.success(), "{error}");
            assert_eq!(Command::new(&binary).status().unwrap().code(), Some(42));
            let advice = std::fs::read_to_string(&trace).unwrap();
            let deferred = matches!(
                kind,
                "small" | "script" | "small-three" | "script-three" | "late-dense-three"
            ) && forced.is_none();
            assert_eq!(
                advice.contains("1071644672, MADV_NOHUGEPAGE"),
                deferred,
                "kind={kind}: {advice}"
            );
            assert_eq!(
                advice.contains("1073741824, MADV_HUGEPAGE"),
                forced.is_none(),
                "{advice}"
            );
            let restored = advice.matches("1073741824, MADV_HUGEPAGE").count() >= 2;
            assert_eq!(
                restored,
                matches!(kind, "script" | "script-three" | "late-dense-three") && forced.is_none(),
                "{advice}"
            );
            if kind.starts_with("small") && deferred {
                let policy = advice.find("1071644672, MADV_NOHUGEPAGE").unwrap();
                let worker = advice.find("CLONE_VM").expect("create a worker");
                assert!(policy < worker, "defer before worker startup: {advice}");
            }
        }
    }
}

#[test]
fn default_startup_preserves_the_original_initial_arena_advice() {
    if !available("strace") {
        eprintln!("skipping: strace is unavailable");
        return;
    }
    let t = TestDir::new();
    let trace = t.path("default.trace");
    let mut command = Command::new("strace");
    command
        .args(["-f", "-e", "trace=mmap,mprotect,madvise,prctl", "-o"])
        .arg(&trace)
        .arg(bald_executable())
        .arg("--version");
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("MIMALLOC_")
        {
            command.env_remove(key);
        }
    }
    let output = command.output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && error.contains("Operation not permitted") {
        eprintln!("skipping: ptrace is unavailable");
        return;
    }
    assert!(output.status.success(), "{error}");
    let trace = std::fs::read_to_string(trace).unwrap();
    assert!(trace.contains("1073741824, MADV_HUGEPAGE"), "{trace}");
    assert!(!trace.contains("MADV_NOHUGEPAGE"), "{trace}");
    // mimalloc's pinned first arena is 1 GiB. Fully committed means the
    // reservation already has read/write access, without per-segment commits.
    assert!(
        trace.contains("1073741824, PROT_READ|PROT_WRITE"),
        "{trace}"
    );
}

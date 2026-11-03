#![cfg(target_os = "linux")]
//! Round-7 audit of bald's size thresholds: inputs just past the cutoffs at
//! which bald switches to parallel or "large link" code paths, compared with
//! the same link below the cutoff and with the reference linker.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const GNU_LD_244: &str = "/opt/bald-test/binutils-2.44/bin/ld";

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// `bald` under the name `ld` (its GNU personality).
fn gnu_bald(t: &TestDir) -> PathBuf {
    let dir = t.path("gnu-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir.join("ld")
}

/// Run `linker args` in its own process group; `None` when it has not
/// finished within `limit` (the whole group, including bald's worker
/// process, is then killed).
fn run_with_limit(t: &TestDir, linker: &Path, args: &[&str], limit: Duration) -> Option<std::process::Output> {
    let mut child = Command::new(linker)
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .expect("spawn linker");
    let deadline = Instant::now() + limit;
    loop {
        if child.try_wait().unwrap().is_some() {
            return Some(child.wait_with_output().unwrap());
        }
        if Instant::now() > deadline {
            // End option parsing so the negative process-group ID stays a PID argument.
            let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", child.id())]).status();
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Severity: crash (hang). Input: realistic-asm (what gcc + gas emit for a
/// translation unit with ~25 MB of string literals: gas keeps a local `.LCn`
/// symbol for every literal referenced with an addend, which every
/// RIP-relative `leaq .LCn(%rip)` is. Found linking the `ld -r` partial link
/// of 400 objects with large string tables, GNU's or bald's own `-r`
/// output alike).
///
/// GNU ld 2.44 links any object whose `SHF_MERGE|SHF_STRINGS` section is
/// large, however many local symbols point into it. bald deadlocks on such a
/// link intermittently (every worker parked in a futex wait, no CPU used,
/// the link never finishes): local-symbol assignment runs in parallel
/// chunks, each `.LCn` lookup calls `FragMap::map_offset`, and the first
/// lookup builds the section's offset radix inside a `OnceLock`
/// (`FragMap::build_bucket`). For a merge input of 4 MiB or more (65,536+
/// 64-byte buckets) that build itself runs `par_chunks_mut` on the rayon
/// pool while holding the `OnceLock`; the initialising worker can steal
/// another local-symbol chunk which then waits on the same `OnceLock` it is
/// initialising (the other workers are already waiting on it), so nothing
/// progresses. Smaller merge sections build the radix serially and never
/// hang. Likely: crates/bald-layout-merge-types/src/lib.rs
/// (`build_bucket`'s parallel fill inside `get_or_init`), reached from
/// crates/bald-layout-assign-locals.
#[test]
fn large_string_merge_section_with_local_labels_does_not_deadlock() {
    if !cfg!(target_arch = "x86_64") || !have("as") {
        eprintln!("skipping: needs an x86-64 host with GNU as");
        return;
    }
    let t = TestDir::new();
    let mut asm = String::from(".section .rodata.str1.1,\"aMS\",@progbits,1\n");
    let count = 300_000;
    for i in 0..count {
        asm.push_str(&format!(
            ".LC{i}: .string \"message number {i} from a big generated table ...............................\"\n"
        ));
    }
    asm.push_str(".data\n.globl table\ntable:\n");
    for i in 0..count {
        asm.push_str(&format!(".quad .LC{i}+8\n"));
    }
    asm.push_str(".text\n.globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n");
    std::fs::write(t.path("big.s"), asm).unwrap();
    let status = Command::new("as").current_dir(t.path("")).args(["big.s", "-o", "big.o"]).status().unwrap();
    assert!(status.success(), "as failed");
    std::fs::remove_file(t.path("big.s")).unwrap();

    if Path::new(GNU_LD_244).exists() {
        let out = run_with_limit(&t, Path::new(GNU_LD_244), &["big.o", "-o", "gnu.out"], Duration::from_secs(120))
            .expect("GNU ld 2.44 finishes");
        assert!(out.status.success(), "GNU ld 2.44: {}", String::from_utf8_lossy(&out.stderr));
    }
    let ld = gnu_bald(&t);
    // The deadlock is a scheduling race; on a 4-core host about half of the
    // links with 8 workers hang. A fixed bald finishes each in a few seconds.
    for attempt in 0..10 {
        let out = run_with_limit(&t, &ld, &["--threads=8", "big.o", "-o", "bald.out"], Duration::from_secs(60));
        let Some(out) = out else {
            panic!("bald hung (no progress for 60 s) on attempt {attempt}; GNU ld 2.44 links the same object");
        };
        assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    }
}

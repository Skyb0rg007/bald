//! Round-34 audit: performance rewrites under memory pressure.
#![cfg(target_os = "linux")]

use std::process::Command;

/// Severity: crash. Input: realistic-asm.
///
/// GNU ld (and ld.lld) link a trivial static program under any address-space
/// limit (`ulimit -v`) that leaves room for their small working set; GNU ld
/// 2.44 links this one under a 100 MiB limit. bald's bump allocator reserves
/// the largest power of two of virtual address space that `mmap` grants
/// (halving from 64 GiB down to 64 MiB), so under a limit just above a power
/// of two it takes roughly half or more of the whole budget for itself. The
/// worker threads' glibc arenas and stacks then cannot be mapped: with four
/// threads the link aborts ("Fatal glibc error: failed to register TLS
/// destructor: out of memory", killed by SIGABRT) under 768-832 MiB limits and
/// fails with "Resource temporarily unavailable (os error 11)" from thread
/// creation under 1216-1280 MiB limits, while it succeeds under smaller limits
/// such as 704 MiB. Observable: builds in address-space-limited CI containers
/// or sandboxes fail (non-monotonically in the limit) with a crash for links
/// the reference linker handles; on hosts with more cores the default thread
/// count widens the failing windows. Likely crate: bald-bumpalloc
/// (`reserve_region`/`init_slow`), which should leave headroom below
/// RLIMIT_AS for the rest of the process.
#[test]
fn address_space_limit_does_not_crash_a_trivial_link() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("start.s");
    std::fs::write(&source, ".globl _start\n_start:\n mov $60, %eax\n xor %edi, %edi\n syscall\n").unwrap();
    let object = dir.path().join("start.o");
    match Command::new("as").arg(&source).arg("-o").arg(&object).status() {
        Ok(status) if status.success() => {}
        _ => {
            eprintln!("skipping: as is unavailable");
            return;
        }
    }
    let bald = bald_test_support_base::bald_executable();
    let mut failures = Vec::new();
    // 640 MiB to 1536 MiB in 64 MiB steps, all far above what the link needs.
    for mib in (640..=1536).step_by(64) {
        let output = dir.path().join(format!("out{mib}"));
        let out = Command::new("bash")
            .arg("-c")
            .arg(format!("ulimit -v {} && exec \"$0\" \"$@\"", mib * 1024))
            .arg(&bald)
            .arg("--threads=4")
            .arg("-o")
            .arg(&output)
            .arg(&object)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if !out.status.success() || !output.exists() {
            failures.push(format!(
                "{mib} MiB: status {:?}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or("")
            ));
        }
    }
    assert!(failures.is_empty(), "trivial link failed under address-space limits:\n{}", failures.join("\n"));
}

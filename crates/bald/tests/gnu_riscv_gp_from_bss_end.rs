#![cfg(target_os = "linux")]
//! GNU's RISC-V script sets `__global_pointer$` to
//! `MIN(__SDATA_BEGIN__ + 0x800, MAX(__DATA_BEGIN__ + 0x800, __BSS_END__ - 0x800))`,
//! where `__BSS_END__` is word-aligned. bald measured from the unaligned
//! image end, so gp moved when the data did not end on a word.
use std::process::Command;

fn symbol(image: &std::path::Path, name: &str) -> u64 {
    let output = Command::new("nm").arg(image).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().find(|line| line.ends_with(&format!(" {name}"))).unwrap_or_else(|| panic!("{text}"));
    u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
}

#[test]
fn gp_is_measured_from_the_aligned_bss_end() {
    if Command::new("riscv64-linux-gnu-as").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("gp.s"), ".globl _start\n_start: ret\n.data\n.space 5001\n").unwrap();
    let status = Command::new("riscv64-linux-gnu-as").arg(path("gp.s")).arg("-o").arg(path("gp.o")).status().unwrap();
    assert!(status.success());
    let output = Command::new(bald_test_support_base::bald_executable())
        .args(["--personality=gnu"])
        .arg(path("gp.o"))
        .arg("-o")
        .arg(path("gp"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let exe = path("gp");
    let (edata, bss_end) = (symbol(&exe, "_edata"), symbol(&exe, "__BSS_END__"));
    assert_ne!(edata % 8, 0);
    assert_eq!(bss_end, edata.next_multiple_of(8));
    assert_eq!(symbol(&exe, "__global_pointer$"), bss_end - 0x800);
}

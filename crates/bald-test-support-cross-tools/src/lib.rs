use bald_test_support_base::cross::Cross;
use bald_test_support_base::elf_core::output_ok;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn aarch64_glibc() -> Option<Cross> {
    Cross::glibc(
        "aarch64-linux-gnu-",
        &["qemu-aarch64-static", "qemu-aarch64"],
        "/usr/aarch64-linux-gnu",
        false,
        "skipping: no aarch64 cross toolchain, sysroot or qemu",
    )
}

/// `<compiler> -c` of `source`, written as `name` in `dir`.
pub fn compile(dir: &Path, compiler: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    output_ok(Command::new(compiler).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), compiler);
    obj
}

/// `(start, end)` of every FDE in `file`, from `readelf --debug-dump=frames`.
pub fn fde_ranges(readelf: &str, file: &Path) -> Vec<(u64, u64)> {
    let out = output_ok(Command::new(readelf).arg("--debug-dump=frames").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains(" FDE "))
        .filter_map(|line| {
            let range = line.split("pc=").nth(1)?.trim();
            let (start, end) = range.split_once("..")?;
            Some((u64::from_str_radix(start, 16).ok()?, u64::from_str_radix(end, 16).ok()?))
        })
        .collect()
}

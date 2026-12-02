use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub fn bald(dir: &Path, driver: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, if driver == "ld" { "ld.bfd" } else { driver }))
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run bald")
}

pub fn bald_bin(dir: &Path, names: &[&str]) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in names {
        bald_as(&bin, name);
    }
    bin
}

pub fn bald_link(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    bald_as(&dir, name)
}

pub fn driver_dir(t: &TestDir, names: &[&str]) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        for name in names {
            bald_as(&dir, name);
        }
    }
    dir
}

/// The driver used by ELF comparisons against GNU ld and LLVM.
pub fn elf_flavor(name: &str) -> &'static str {
    match name {
        "gnu" | "ld" | "ld.bfd" => "ld.bfd",
        "lld" | "ld.lld" => "ld.lld",
        _ => panic!("unknown ELF driver {name}"),
    }
}

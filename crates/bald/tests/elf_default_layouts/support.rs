//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_as;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

/// Assembles x86-64 `source` with the host `as`.
pub(crate) fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

pub(crate) fn assemble_with(t: &TestDir, tool: &[&str], name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = t.path(&format!("{name}.o"));
    let out = Command::new(tool[0]).args(&tool[1..]).arg(&src).arg("-o").arg(&obj).output().expect("run assembler");
    assert!(out.status.success(), "{tool:?}: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

pub(crate) fn bald(t: &TestDir, args: &[&str]) -> Output {
    Command::new(bald_as(t.dir.path(), "ld"))
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(args)
        .output()
        .expect("run bald")
}

pub(crate) fn bald_bin(dir: &Path, names: &[&str]) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in names {
        bald_as(&bin, name);
    }
    bin
}

pub(crate) fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir
}

pub(crate) fn exit_code(exe: &Path) -> Option<i32> {
    Command::new(exe).output().unwrap().status.code()
}

pub(crate) fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

pub(crate) fn run(dir: &Path, runner: &[&str], exe: &str) -> (Option<i32>, String) {
    let mut command = match runner.split_first() {
        Some((first, rest)) => {
            let mut command = Command::new(first);
            command.args(rest).arg(dir.join(exe));
            command
        }
        None => Command::new(dir.join(exe)),
    };
    let output = command.current_dir(dir).output().unwrap();
    (output.status.code(), String::from_utf8_lossy(&output.stdout).into_owned())
}

pub(crate) fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

pub(crate) fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

pub(crate) fn w_in_relro_pages(image: &Path, page: u64) -> Option<String> {
    let readelf = |flag: &str| {
        let out = Command::new("readelf").arg(flag).arg(image).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    let segments = readelf("-lW");
    let relro: Vec<_> = segments
        .lines()
        .find(|l| l.trim_start().starts_with("GNU_RELRO"))
        .expect("PT_GNU_RELRO")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let (start, end) = (hex(&relro[2]), hex(&relro[2]) + hex(&relro[5]));
    let sections = readelf("-SW");
    let w = sections
        .lines()
        .find_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            let at = f.iter().position(|x| *x == ".w")?;
            Some(hex(f[at + 2]))
        })
        .expect(".w");
    let (lo, hi) = (start & !(page - 1), end & !(page - 1));
    (lo..hi).contains(&w).then(|| {
        format!(
            ".w at {w:#x} is inside the protected RELRO pages [{lo:#x}, {hi:#x}) (PT_GNU_RELRO {start:#x}..{end:#x})"
        )
    })
}

pub(crate) fn x86_64_tools() -> bool {
    let ok = cfg!(target_arch = "x86_64") && ["gcc", "readelf"].iter().all(|t| available(t));
    if !ok {
        eprintln!("skipping: needs an x86-64 host with gcc and readelf");
    }
    ok
}

/// Assembles `source` for `triple` with LLVM MC.
pub(crate) fn llvm_mc(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Compiles `source` with gcc at `-O1` and links it with bald as `ld.lld`
/// (`-fuse-ld=lld -B<bald symlink>`) and `args`.
pub(crate) fn gcc_lld(dir: &Path, source: &str, args: &[&str], out: &str) -> PathBuf {
    let src = dir.join(format!("{out}.c"));
    std::fs::write(&src, source).unwrap();
    let exe = dir.join(out);
    let result = Command::new("gcc")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(["-O1", "-w", "-fuse-ld=lld"])
        .arg(format!("-B{}", bald_bin(dir, &["ld.lld"]).display()))
        .arg(&src)
        .args(args)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(result.status.success(), "gcc -fuse-ld=lld {args:?}: {}", String::from_utf8_lossy(&result.stderr));
    exe
}

/// A directory with `ld`, `ld.bfd` and `ld.lld` all naming `program`, for
/// gcc's `-B`.
pub(crate) fn tool_dir(t: &TestDir, name: &str, program: &Path) -> String {
    let dir = t.path(name);
    std::fs::create_dir_all(&dir).unwrap();
    for tool in ["ld", "ld.bfd", "ld.lld"] {
        std::os::unix::fs::symlink(program, dir.join(tool)).unwrap();
    }
    format!("-B{}/", dir.display())
}

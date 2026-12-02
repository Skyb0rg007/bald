use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::elf_core::output_ok;

/// clang's flags for a freestanding position-independent aarch64 object.
pub const AARCH64_PIC: &[&str] =
    &["-target", "aarch64-linux-gnu", "-O1", "-fpic", "-ffreestanding", "-fno-asynchronous-unwind-tables"];

/// Write `text` to `src` and compile it with `clang <flags> -c` to the object
/// beside it.
pub fn clang_object(src: &Path, text: &str, flags: &[&str]) -> PathBuf {
    std::fs::write(src, text).unwrap();
    let obj = src.with_extension("o");
    output_ok(Command::new("clang").args(flags).arg("-c").arg(src).arg("-o").arg(&obj), "clang");
    obj
}

/// Link `inputs` into `out` with `bald --no-fork <args>`, requiring success.
pub fn bald_ok(out: &Path, args: &[&str], inputs: &[&Path]) -> Output {
    let mut command = Command::new(crate::bald_bfd_executable());
    let args = bald_test_support_lld::take_elf_flavor(&mut command, args);
    output_ok(command.arg("--no-fork").args(args).arg("-o").arg(out).args(inputs), "bald")
}

/// Does `program --version` run and succeed?
pub fn available(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// Are all of `names` [`available`]? Names the first missing one, so the
/// caller skips visibly ("skipping:").
pub fn tools_available(names: &[&str]) -> bool {
    match names.iter().find(|name| !available(name)) {
        Some(name) => {
            eprintln!("skipping: {name} is not available");
            false
        }
        None => true,
    }
}

/// Can `compiler -m32` (`gcc` or `g++`) link and run a program? Compiling
/// alone is not enough: hosts often have the i386 headers without its
/// startup files or C++ runtime.
pub fn m32_links(compiler: &str) -> bool {
    let dir = std::env::temp_dir().join(format!("bald-m32-probe-{compiler}-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let source = dir.join(if compiler.ends_with("++") { "probe.cc" } else { "probe.c" });
    let image = dir.join("probe");
    let ok = std::fs::write(&source, "int main(void) { return 0; }\n").is_ok()
        && Command::new(compiler)
            .arg("-m32")
            .arg(&source)
            .arg("-o")
            .arg(&image)
            .output()
            .is_ok_and(|out| out.status.success())
        && Command::new(&image).status().is_ok_and(|status| status.success());
    let _ = std::fs::remove_dir_all(&dir);
    ok
}

/// Whether the GNU ld at `linker` is of binutils `since` (major, minor) or
/// later: a reference row whose expectations came from a newer ld skips.
pub fn gnu_ld_since(linker: &std::path::Path, since: (u32, u32)) -> bool {
    let Ok(out) = Command::new(linker).arg("--version").output() else { return false };
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text.lines().next().and_then(|line| line.split_whitespace().last()).unwrap_or_default();
    let mut parts = version.split('.').map(|part| part.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= since
}

/// GNU `readelf`, or LLVM's drop-in when GNU binutils are absent.
pub fn readelf() -> &'static str {
    static PICK: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    PICK.get_or_init(|| {
        if available("readelf") {
            "readelf"
        } else if available("greadelf") {
            "greadelf"
        } else {
            "llvm-readelf"
        }
    })
}

pub fn readelf_stdout(args: &[&str], image: &Path) -> String {
    let output = output_ok(Command::new(readelf()).args(args).arg(image), "readelf");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The instruction mnemonics of `function`, in order, as a GNU `objdump -d`
/// prints them.
pub fn objdump_mnemonics(objdump: &str, file: &Path, function: &str) -> Vec<String> {
    let output = Command::new(objdump).arg("-d").arg(file).output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .split(&format!("<{function}>:"))
        .nth(1)
        .unwrap_or("")
        .lines()
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split('\t').nth(2).map(|m| m.trim().to_string()))
        .collect()
}

/// Symbol address reported by `llvm-nm`.
pub fn sym_addr(exe: &Path, name: &str) -> u64 {
    sym_addr_opt(exe, name).unwrap_or_else(|| panic!("no symbol {name} in {}", exe.display()))
}

/// Symbol address reported by `llvm-nm`, `None` when the name is absent
/// (e.g. a symbol of an ICF-folded section, which `.symtab` omits).
pub fn sym_addr_opt(exe: &Path, name: &str) -> Option<u64> {
    let output = Command::new("llvm-nm").arg(exe).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find(|line| line.split_whitespace().nth(2) == Some(name))
        .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
}

/// Read bytes at a virtual address, mapping through the containing ELF
/// `PROGBITS` section.
pub fn read_at_va(exe: &Path, va: u64, len: usize) -> Vec<u8> {
    let text = readelf_stdout(&["-S", "-W"], exe);
    for line in text.lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if let Some(kind) = columns.iter().position(|column| column.starts_with("PROGBITS"))
            && let (Ok(address), Ok(offset), Ok(size)) = (
                u64::from_str_radix(columns[kind + 1], 16),
                u64::from_str_radix(columns[kind + 2], 16),
                u64::from_str_radix(columns[kind + 3], 16),
            )
            && va >= address
            && va + len as u64 <= address + size
        {
            let file = std::fs::read(exe).unwrap();
            let file_offset = (offset + (va - address)) as usize;
            return file[file_offset..file_offset + len].to_vec();
        }
    }
    panic!("va {va:#x} not in any PROGBITS section");
}

pub fn objdump_text(exe: &std::path::Path) -> String {
    let output = std::process::Command::new("llvm-objdump").arg("-d").arg(exe).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Index Clang bitcode with the matching LLVM archiver; GNU ar handles GCC IR.
pub fn compiler_archiver(compiler: &str) -> String {
    if !Path::new(compiler).file_name().and_then(|name| name.to_str()).is_some_and(|name| name.starts_with("clang")) {
        return "ar".into();
    }
    let output = output_ok(Command::new(compiler).arg("-print-prog-name=llvm-ar"), "locate LLVM archiver");
    let program = String::from_utf8(output.stdout).unwrap().trim().to_owned();
    assert!(!program.is_empty(), "clang returned no LLVM archiver");
    program
}

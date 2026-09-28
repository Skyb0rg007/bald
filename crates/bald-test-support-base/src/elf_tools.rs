use std::path::Path;
use std::process::Command;

/// Does `program --version` run and succeed?
pub fn available(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

/// GNU `readelf`, or LLVM's drop-in when GNU binutils are absent.
pub fn readelf() -> &'static str {
    static PICK: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    PICK.get_or_init(|| {
        if available("readelf") {
            "readelf"
        } else {
            "llvm-readelf"
        }
    })
}

/// The standard output of `readelf <args> <image>`.
pub fn readelf_stdout(args: &[&str], image: &Path) -> String {
    let output = Command::new(readelf())
        .args(args)
        .arg(image)
        .output()
        .unwrap();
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
    let output = Command::new("llvm-nm").arg(exe).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find(|line| line.split_whitespace().nth(2) == Some(name))
        .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
        .unwrap_or_else(|| panic!("no symbol {name} in {}", exe.display()))
}

/// Read bytes at a virtual address, mapping through the containing ELF
/// `PROGBITS` section.
pub fn read_at_va(exe: &Path, va: u64, len: usize) -> Vec<u8> {
    let text = readelf_stdout(&["-S", "-W"], exe);
    for line in text.lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if let Some(kind) = columns
            .iter()
            .position(|column| column.starts_with("PROGBITS"))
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

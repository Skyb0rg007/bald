use std::path::Path;
use std::process::Command;

use crate::elf_tools::{readelf, readelf_stdout};

/// The freestanding fixture the script tests link: a program with its own
/// syscall stubs (no libc), several function and data sections, a table
/// gathered by the script, and one function nothing calls.
pub const SCRIPT_FIXTURE: &str = r#"
typedef unsigned long u64;
static long sys_write(int fd, const void *b, u64 n) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(1L), "D"((long)fd), "S"(b), "d"(n)
                     : "rcx", "r11", "memory");
    return r;
}
static void sys_exit(int c) {
    __asm__ volatile("syscall" :: "a"(60L), "D"((long)c));
    __builtin_unreachable();
}
__attribute__((section(".mytable"), used)) int t_two = 2;
__attribute__((section(".mytable"), used)) int t_three = 3;
extern int table_start[], table_end[];
extern char __bss_begin[], __bss_end[];
static const char hello[] = "script hello\n";
int gdata = 7;
int gbss[16];
int gcommon;
__attribute__((noinline)) static void say(const char *s, u64 n) { sys_write(1, s, n); }
__attribute__((noinline)) static int dead_function(void) { return 12345; }
void _start(void) {
    int sum = 0;
    for (int *p = table_start; p < table_end; p++) sum += *p;
    gbss[3] = 4;
    gcommon = 1;
    say(hello, sizeof hello - 1);
    int ok = sum == 5 && gdata == 7 && gbss[3] == 4 && __bss_end > __bss_begin
             && (char *)table_end - (char *)table_start == 8;
    sys_exit(ok ? 0 : 1);
}
"#;

/// A script covering what a freestanding image actually asks for: a fixed
/// load address, ordering, alignment inside a section, a KEEP'd table with
/// symbols around it, commons, and a discard list.
pub const SCRIPT_TEXT: &str = r"
ENTRY(_start)
SECTIONS
{
  . = 0x200000 + SIZEOF_HEADERS;
  .text : { *(.text.startup) *(.text .text.*) }
  . = ALIGN(4096);
  .rodata : {
    *(.rodata .rodata.*)
    . = ALIGN(64);
    table_start = .;
    KEEP(*(SORT_BY_NAME(.mytable)))
    table_end = .;
  }
  . = ALIGN(4096);
  .data : { *(.data .data.*) }
  __bss_begin = .;
  .bss : { *(.bss .bss.*) *(COMMON) }
  __bss_end = .;
  _end = ALIGN(16);
  /DISCARD/ : { *(.comment) *(.note.*) *(.eh_frame) }
}
";

/// Section (address, size) by name, from readelf's section table.
pub fn section_table(exe: &Path) -> Vec<(String, u64, u64)> {
    let out = Command::new(readelf()).args(["-SW"]).arg(exe).output().unwrap();
    assert!(out.status.success(), "readelf rejected {}", exe.display());
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let l = line.trim_start().strip_prefix('[')?;
            let (_, rest) = l.split_once(']')?;
            let f: Vec<&str> = rest.split_whitespace().collect();
            let (name, addr, size) = (f.first()?, f.get(2)?, f.get(4)?);
            Some((name.to_string(), u64::from_str_radix(addr, 16).ok()?, u64::from_str_radix(size, 16).ok()?))
        })
        .collect()
}

pub fn symbol_value(exe: &Path, want: &str) -> Option<u64> {
    symbol_values(exe, [want])[0]
}

pub fn symbol_values<const N: usize>(exe: &Path, names: [&str; N]) -> [Option<u64>; N] {
    let table = readelf_stdout(&["-sW"], exe);
    names.map(|want| {
        table.lines().find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() >= 8 && f.last() == Some(&want)).then(|| u64::from_str_radix(f[1], 16).ok())?
        })
    })
}

/// GNU ld for differential checks (layout baseline: binutils 2.44). An explicit
/// reference avoids comparing layout policies from different binutils releases.
/// A missing default ld skips tests; a broken explicit reference is an error.
pub fn system_ld() -> Option<&'static str> {
    static PICK: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    PICK.get_or_init(|| {
        let configured = std::env::var("BALD_REFERENCE_GNU_LD").ok();
        let program = configured.as_deref().unwrap_or("ld");
        let ready = Command::new(program).arg("--version").output().is_ok_and(|output| output.status.success());
        assert!(configured.is_none() || ready, "BALD_REFERENCE_GNU_LD={program} is not executable");
        ready.then(|| program.to_owned())
    })
    .as_deref()
}

/// Resolve the reference command before placing it in a compiler driver's
/// `-B` directory: a relative symlink to `ld` would point inside that directory.
pub fn system_ld_path() -> Option<std::path::PathBuf> {
    let linker = system_ld()?;
    let path = std::fs::canonicalize(linker).ok().or_else(|| {
        std::env::split_paths(&std::env::var_os("PATH")?).find_map(|dir| std::fs::canonicalize(dir.join(linker)).ok())
    });
    Some(path.unwrap_or_else(|| panic!("cannot locate GNU reference {linker}")))
}

/// The LOAD segments of an image: (vaddr, paddr, filesz, memsz).
pub fn load_segments(exe: &Path) -> Vec<(u64, u64, u64, u64)> {
    readelf_stdout(&["-lW"], exe)
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.first() != Some(&"LOAD") {
                return None;
            }
            let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
            Some((hex(f[2])?, hex(f[3])?, hex(f[4])?, hex(f[5])?))
        })
        .collect()
}

/// The firmware fixture: code and read-only data in "flash", initialized
/// data that runs from "ram" but is stored in flash, and .bss.
pub const FIRMWARE_FIXTURE: &str = "
    .text
    .globl _start
_start:
    lea data_lo(%rip), %rax
    mov (%rax), %ebx
    ret
    .section .rodata
    .quad 0x1111
    .data
    .globl data_lo
data_lo: .quad 0x2222
    .bss
    .globl bvar
bvar: .zero 32
";

pub const FIRMWARE_SCRIPT: &str = r"
MEMORY
{
  flash (rx) : ORIGIN = 0x08000000, LENGTH = 512K
  ram  (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}
_stack_top = ORIGIN(ram) + LENGTH(ram);
SECTIONS
{
  .vectors : { LONG(_stack_top) LONG(_start) QUAD(0xdeadbeefcafef00d) } > flash
  .text : { *(.text*) } > flash
  .rodata : { *(.rodata*) } > flash
  _data_load = LOADADDR(.data);
  .data : { _data_start = .; *(.data*) _data_end = .; } > ram AT> flash
  .bss (NOLOAD) : { *(.bss*) } > ram
}
";

/// Every relocation `--emit-relocs` keeps must describe the bytes the
/// linker actually wrote: for an absolute record the stored value is
/// `symbol + addend`, for a PC-relative one it is that minus the site's own
/// address. Returns (checked, disagreeing).
pub fn verify_emitted_relocs(exe: &Path) -> (usize, Vec<String>) {
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0);
    // Allocated sections, to map an address back to a file offset.
    let secs: Vec<(u64, u64, u64)> = {
        readelf_stdout(&["-SW"], exe)
            .lines()
            .filter_map(|l| {
                let l = l.trim_start().strip_prefix('[')?;
                let (_, rest) = l.split_once(']')?;
                let f: Vec<&str> = rest.split_whitespace().collect();
                if f.len() < 5 || f[1] == "NOBITS" {
                    return None;
                }
                Some((hex(f[2]), hex(f[3]), hex(f[4])))
            })
            .collect()
    };
    let bytes = std::fs::read(exe).unwrap();
    let at = |addr: u64, n: usize| -> Option<i64> {
        let (a, off, _) = *secs.iter().find(|&&(a, _, s)| a != 0 && a <= addr && addr < a + s)?;
        let o = (off + (addr - a)) as usize;
        let raw = bytes.get(o..o + n)?;
        let mut v = [0u8; 8];
        v[..n].copy_from_slice(raw);
        let x = i64::from_le_bytes(v);
        // Sign-extend a 4-byte field.
        Some(if n == 4 { x as i32 as i64 } else { x })
    };
    let text = readelf_stdout(&["-rW"], exe);
    let (mut checked, mut bad) = (0usize, Vec::new());
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[0].len() != 16 || u64::from_str_radix(f[0], 16).is_err() {
            continue;
        }
        let (site, kind, value) = (hex(f[0]), f[2], hex(f[3]));
        // A call routed through a PLT stub stores the stub's address, not
        // the import's; GNU ld's own output does the same.
        if value == 0 {
            continue;
        }
        let addend = {
            let a = hex(f[f.len() - 1]) as i64;
            if f[f.len() - 2] == "-" { -a } else { a }
        };
        let (n, want) = match kind {
            "R_X86_64_64" => (8, value as i64 + addend),
            "R_X86_64_PC32" | "R_X86_64_PLT32" => (4, value as i64 + addend - site as i64),
            _ => continue,
        };
        let Some(got) = at(site, n) else { continue };
        checked += 1;
        if got != want {
            bad.push(format!("{site:#x} {kind}: stored {got:#x}, record says {want:#x}"));
        }
    }
    (checked, bad)
}

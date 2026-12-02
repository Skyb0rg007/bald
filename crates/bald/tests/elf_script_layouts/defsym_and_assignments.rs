#![cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_bfd_executable;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::write(dir.join("a.s"), ".text\n.globl _start\n_start: ret\n").unwrap();
        let out = Command::new("as").args(["a.s", "-o", "a.o"]).current_dir(&dir).output().unwrap();
        assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
        for name in ["ld", "ld.lld"] {
            bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// Assemble `source` into `a.o`, replacing the default object.
    fn assemble(&self, source: &str) {
        self.write("a.s", source);
        let out = Command::new("as").args(["a.s", "-o", "a.o"]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// The first PT_LOAD's offset, vaddr, paddr, filesz and memsz.
    fn first_load(&self) -> Vec<u64> {
        let out = Command::new("readelf").args(["-lW", "out"]).current_dir(&self.dir).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let load = text.lines().find(|line| line.trim_start().starts_with("LOAD")).unwrap_or_else(|| panic!("{text}"));
        load.split_whitespace()
            .skip(1)
            .take(5)
            .map(|field| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap())
            .collect()
    }

    /// Link `a.o` with bald run as `ld` or `ld.lld`, then return `nm` lines.
    fn link(&self, linker: &str, args: &[&str]) -> String {
        let out = Command::new(self.dir.join(linker))
            .arg("--no-fork")
            .arg("a.o")
            .args(args)
            .args(["-o", "out"])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        nm(&self.dir.join("out"))
    }
}

fn nm(path: &Path) -> String {
    let out = Command::new("nm").arg(path).output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

fn value(symbols: &str, name: &str) -> Option<u64> {
    symbols.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let (value, _, symbol) = (fields.next()?, fields.next()?, fields.next()?);
        (symbol == name).then(|| u64::from_str_radix(value, 16).unwrap())
    })
}

/// `--defsym .=EXPR` is an assignment to the location counter, not to a symbol
/// named `.`. GNU ld and LLD both accept it and never put a symbol called `.`
/// in the output (with the built-in layout it has no visible effect; before a
/// `-T` script it moves the start address).
#[test]
fn defsym_dot_without_a_script_defines_no_symbol() {
    let case = Case::new();
    for linker in ["ld", "ld.lld"] {
        let symbols = case.link(linker, &["--defsym", ".=0x500000"]);
        assert_eq!(value(&symbols, "."), None, "{linker}: symbol `.` must not exist:\n{symbols}");
    }
}

/// GNU ld splices an implicit linker script (a non-object input file
/// parsed as a script) into the statement list at that input's position on
/// the command line, so its assignments precede a later `--defsym`, and
/// `DEFINED(sym)` in the script does not see a `--defsym sym` that follows
/// it (as with `-T`, where bald already agrees).
#[test]
fn implicit_script_precedes_a_later_defsym_for_defined() {
    let case = Case::new();
    case.write("implicit.ld", "x = DEFINED(a) ? 5 : 6;\n");
    let symbols = case.link("ld", &["-T", "implicit.ld", "--defsym", "a=1"]);
    assert_eq!(value(&symbols, "x"), Some(6), "-T control:\n{symbols}");
    let symbols = case.link("ld", &["implicit.ld", "--defsym", "a=1"]);
    assert_eq!(value(&symbols, "x"), Some(6), "implicit script:\n{symbols}");
}

/// Native absolute symbols stay visible after input resolution, including
/// when the input object follows an implicit script. A later command-line
/// absolute assignment still obeys its original statement order.
#[test]
fn defined_sees_native_absolute_symbols_after_an_implicit_script() {
    let case = Case::new();
    case.assemble(".text\n.globl _start\n_start: ret\n.globl native_abs\n.set native_abs, 123\n");
    case.write("implicit.ld", "x = DEFINED(native_abs) ? native_abs : 1;\n");
    let output = Command::new(case.dir.join("ld"))
        .args(["--no-fork", "implicit.ld", "a.o", "-o", "out"])
        .current_dir(&case.dir)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(value(&nm(&case.dir.join("out")), "x"), Some(123));
}

/// LLD gives every `--defsym` assignment script order 0, so a
/// `DEFINED(name)` anywhere, including inside that defsym's own expression,
/// sees a name the command line defines: LLD's DEFINED is
/// `isDefined() && scriptSymOrder(sym) < order(DEFINED)`.
#[test]
fn lld_defsym_sees_its_own_name_as_defined() {
    let case = Case::new();
    let symbols = case.link("ld.lld", &["--defsym", "a=DEFINED(a)+1"]);
    assert_eq!(value(&symbols, "a"), Some(2), "{symbols}");
}

/// `DEFINED(name)` is true only for a symbol that is defined at that
/// point. The linker-reserved names (`_end`, `end`, `_edata`, `etext`,
/// `__bss_start`, `__executable_start`, `__ehdr_start`, `__init_array_start`,
/// ...) are defined only by the default script's own assignments (GNU) or on
/// demand for an undefined reference (LLD); `DEFINED` is not a reference. So
/// with a `-T` script that does not assign them, or in an implicit script read
/// before the default script's assignments, GNU ld 2.42 and ld.lld 23 give 0.
#[test]
fn defined_is_false_for_unassigned_reserved_symbols() {
    let case = Case::new();
    let names =
        ["_end", "end", "_edata", "etext", "__bss_start", "__executable_start", "__ehdr_start", "__init_array_start"];
    let mut script = String::from("SECTIONS { .text : { *(.text) } }\n");
    let mut implicit = String::new();
    for (index, name) in names.iter().enumerate() {
        script.push_str(&format!("d{index} = DEFINED({name});\n"));
        implicit.push_str(&format!("d{index} = DEFINED({name});\n"));
    }
    case.write("script.ld", &script);
    case.write("implicit.ld", &implicit);
    for linker in ["ld", "ld.lld"] {
        for args in [&["-T", "script.ld"][..], &["implicit.ld"][..]] {
            let symbols = case.link(linker, args);
            for (index, name) in names.iter().enumerate() {
                assert_eq!(value(&symbols, &format!("d{index}")), Some(0), "{linker} {args:?}: DEFINED({name})");
            }
        }
    }
}

/// LLD computes a PHDRS segment's `p_flags` (when the PHDRS entry has
/// no FLAGS) as PF_R plus the flags of every output section assigned to it,
/// including empty ones it keeps: an assembler object's empty `.data`/`.bss`
/// (SHF_WRITE) placed in a segment, explicitly or as orphans inheriting the
/// previous section's `:phdr`, make that segment RW (ld.lld 18 and 23).
#[test]
fn lld_phdrs_flags_include_empty_sections() {
    let case = Case::new();
    case.write(
        "phdrs.ld",
        "PHDRS { t PT_LOAD FILEHDR PHDRS; d PT_LOAD; }\n\
         SECTIONS { . = SIZEOF_HEADERS; .text : { *(.text) } :t .d : { BYTE(1) } :d }\n",
    );
    case.link("ld.lld", &["-T", "phdrs.ld"]);
    let out = Command::new("readelf").args(["-lW", "out"]).current_dir(&case.dir).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let loads: Vec<&str> = text.lines().filter(|line| line.trim_start().starts_with("LOAD")).collect();
    assert_eq!(loads.len(), 2, "{text}");
    assert!(loads[1].contains(" RW "), "second LOAD must be RW like ld.lld:\n{text}");
}

/// MEMORY `ORIGIN`/`LENGTH` expressions see what the reference linker
/// knows when it evaluates them. LLD evaluates them lazily during address
/// assignment: `SIZEOF_HEADERS` is the real header size and an object's
/// symbol has its final value (ld.lld 23: `ORIGIN = 0x8000 + SIZEOF_HEADERS`
/// -> 0x8158 here, `ORIGIN = _start` -> 0x1000). GNU ld evaluates them before
/// layout, where `SIZEOF_HEADERS` is not yet valid: it warns "invalid origin
/// / invalid length for memory region" and uses ORIGIN 0 and LENGTH ~0
/// (GNU ld 2.42/2.44).
#[test]
fn memory_expressions_see_headers_and_symbols_as_the_reference_does() {
    let case = Case::new();
    let script = |ram: &str| {
        format!(
            "MEMORY {{ rom : ORIGIN = 0x1000, LENGTH = 4K ram : {ram} }}\n\
             SECTIONS {{ .text : {{ *(.text) }} >rom }}\n\
             a = ORIGIN(ram); b = LENGTH(ram); h = SIZEOF_HEADERS;\n"
        )
    };
    case.write("headers.ld", &script("ORIGIN = 0x8000 + SIZEOF_HEADERS, LENGTH = 0x1000 - SIZEOF_HEADERS"));
    let symbols = case.link("ld", &["-T", "headers.ld"]);
    assert_eq!((value(&symbols, "a"), value(&symbols, "b")), (Some(0), Some(u64::MAX)), "GNU defaults:\n{symbols}");
    let symbols = case.link("ld.lld", &["-T", "headers.ld"]);
    let headers = value(&symbols, "h").unwrap();
    assert_eq!(value(&symbols, "a"), Some(0x8000 + headers), "LLD header size:\n{symbols}");
    case.write("symbol.ld", &script("ORIGIN = _start, LENGTH = 1K"));
    let symbols = case.link("ld.lld", &["-T", "symbol.ld"]);
    assert_eq!(value(&symbols, "a"), Some(0x1000), "LLD object symbol:\n{symbols}");
}

/// A PHDRS segment with FILEHDR/PHDRS is extended back over the ELF
/// headers in both address spaces: p_offset 0, p_vaddr = the first section's
/// address minus the header bytes, p_filesz/p_memsz covering headers and
/// sections. `AT(expr)` sets only p_paddr (GNU ld 2.42/2.44, ld.lld 23 for
/// p_vaddr). Every section must still satisfy
/// `sh_addr - p_vaddr == sh_offset - p_offset`.
#[test]
fn gnu_phdrs_at_keeps_header_extension_in_vaddr() {
    let case = Case::new();
    case.write(
        "at.ld",
        "PHDRS { t PT_LOAD FILEHDR PHDRS AT(0x10000); }\n\
         SECTIONS { . = SIZEOF_HEADERS; .text : { *(.text) } :t }\n",
    );
    case.link("ld", &["-T", "at.ld"]);
    let out = Command::new("readelf").args(["-lW", "out"]).current_dir(&case.dir).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let load = text.lines().find(|line| line.trim_start().starts_with("LOAD")).unwrap_or_else(|| panic!("{text}"));
    let fields: Vec<u64> = load
        .split_whitespace()
        .skip(1)
        .take(5)
        .map(|field| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap())
        .collect();
    assert_eq!(fields, [0, 0, 0x10000, 0x79, 0x79], "offset, vaddr, paddr, filesz, memsz:\n{text}");
}

/// GNU ld gives a PT_LOAD that has FILEHDR but no PHDRS keyword and no
/// sections a p_filesz/p_memsz running from the ELF header through the
/// program header table that follows it (ehdr + e_phnum * e_phentsize):
/// `PHDRS { p0 PT_LOAD FILEHDR; p1 PT_LOAD; }` with `.text` in `p1` gives
/// p0 filesz 0xb0 on x86-64 (0x40 + 2 * 0x38), 0xe8 with a third PHDRS entry
/// (GNU ld 2.42 and 2.44). LLD gives 0x40 (bald's LLD mode agrees).
#[test]
fn gnu_filehdr_only_load_spans_the_program_headers() {
    let case = Case::new();
    case.write(
        "filehdr.ld",
        "PHDRS { p0 PT_LOAD FILEHDR; p1 PT_LOAD; }\nSECTIONS { . = 0x1000; .text : { *(.text) } :p1 }\n",
    );
    case.link("ld", &["-T", "filehdr.ld"]);
    let out = Command::new("readelf").args(["-lW", "out"]).current_dir(&case.dir).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let load = text.lines().find(|line| line.trim_start().starts_with("LOAD")).unwrap_or_else(|| panic!("{text}"));
    let fields: Vec<u64> = load
        .split_whitespace()
        .skip(1)
        .take(5)
        .map(|field| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap())
        .collect();
    assert_eq!(fields, [0, 0, 0, 0xb0, 0xb0], "offset, vaddr, paddr, filesz, memsz:\n{text}");
}

/// LLD sizes a segment from its first and last member sections:
/// `p_filesz = last->offset - first->offset`, plus `last->size` unless
/// `last` is NOBITS (Writer.cpp `setPhdrs`). Whatever lies between them in
/// the file, including a section of another segment or `:NONE`, is covered.
#[test]
fn lld_phdrs_filesz_runs_to_the_last_member_offset() {
    let case = Case::new();
    case.assemble(
        ".text\n.globl _start\n_start: ret\n.section .rodata,\"a\"\n.quad 1\n.data\n.quad 2\n.bss\n.zero 16\n",
    );
    case.write(
        "nobits.ld",
        "PHDRS { a PT_LOAD; }\nSECTIONS { . = 0x1000; .text : { *(.text) } :a .rodata : { *(.rodata) } :a \
         .data : { *(.data) } :NONE .bss : { *(.bss) } :a }\n",
    );
    case.link("ld.lld", &["-T", "nobits.ld"]);
    assert_eq!(case.first_load(), [0x1000, 0x1000, 0x1000, 0x11, 0x21], "offset, vaddr, paddr, filesz, memsz");
}

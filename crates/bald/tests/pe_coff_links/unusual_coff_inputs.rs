//! Round-34 audit (COFFIN): how lld-link (and the `ld.lld` MinGW driver)
//! read unusual COFF input constructs, compared with LLD 23.1.1. The objects
//! are written byte by byte below, so the tests need no assembler.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, bald_as_lld_link, pe_section, read_u32};
use std::path::{Path, PathBuf};
use std::process::Output;

const AMD64: u16 = 0x8664;
const I386: u16 = 0x14c;
const REL32: u16 = 4;
const EXTERNAL: u8 = 2;
const STATIC: u8 = 3;
const FUNCTION_CLASS: u8 = 101;
const WEAK_EXTERNAL: u8 = 105;
const TEXT: u32 = 0x6050_0020;
const DATA: u32 = 0xC030_0040;

/// A relocation: `(offset, symbol index, type)`.
type Relocation = (u32, u32, u16);
/// A section: name, characteristics, data and relocations.
type Section = ([u8; 8], u32, Vec<u8>, Vec<Relocation>);

/// A COFF object built record by record.
struct Coff {
    machine: u16,
    sections: Vec<Section>,
    symbols: Vec<[u8; 18]>,
    strings: Vec<u8>,
}

impl Coff {
    fn new(machine: u16) -> Self {
        Coff { machine, sections: Vec::new(), symbols: Vec::new(), strings: Vec::new() }
    }
    /// Add a section; relocations are `(offset, symbol index, type)`.
    fn section(&mut self, name: &str, chars: u32, data: &[u8], relocs: &[(u32, u32, u16)]) -> i16 {
        let mut raw = [0u8; 8];
        raw[..name.len()].copy_from_slice(name.as_bytes());
        self.sections.push((raw, chars, data.to_vec(), relocs.to_vec()));
        self.sections.len() as i16
    }
    /// Add a symbol with `aux` records; returns its index.
    fn symbol(&mut self, name: &str, value: u32, section: i16, ty: u16, class: u8, aux: &[[u8; 18]]) -> u32 {
        let index = self.symbols.len() as u32;
        let mut record = [0u8; 18];
        if name.len() <= 8 {
            record[..name.len()].copy_from_slice(name.as_bytes());
        } else {
            let offset = 4 + self.strings.len() as u32;
            self.strings.extend_from_slice(name.as_bytes());
            self.strings.push(0);
            record[4..8].copy_from_slice(&offset.to_le_bytes());
        }
        record[8..12].copy_from_slice(&value.to_le_bytes());
        record[12..14].copy_from_slice(&section.to_le_bytes());
        record[14..16].copy_from_slice(&ty.to_le_bytes());
        record[16] = class;
        record[17] = aux.len() as u8;
        self.symbols.push(record);
        self.symbols.extend_from_slice(aux);
        index
    }
    /// A weak external `name` falling back to symbol `tag` with search
    /// characteristic `search` (3 = ALIAS, 4 = ANTI_DEPENDENCY).
    fn weak(&mut self, name: &str, tag: u32, search: u32) -> u32 {
        let mut aux = [0u8; 18];
        aux[..4].copy_from_slice(&tag.to_le_bytes());
        aux[4..8].copy_from_slice(&search.to_le_bytes());
        self.symbol(name, 0, 0, 0, WEAK_EXTERNAL, &[aux])
    }
    fn bytes(&self) -> Vec<u8> {
        let mut offset = 20 + 40 * self.sections.len();
        let mut headers = Vec::new();
        let mut body = Vec::new();
        for (name, chars, data, relocs) in &self.sections {
            let data_at = if data.is_empty() { 0 } else { offset + body.len() };
            body.extend_from_slice(data);
            let relocs_at = if relocs.is_empty() { 0 } else { offset + body.len() };
            for &(at, symbol, kind) in relocs {
                body.extend_from_slice(&at.to_le_bytes());
                body.extend_from_slice(&symbol.to_le_bytes());
                body.extend_from_slice(&kind.to_le_bytes());
            }
            headers.extend_from_slice(name);
            for field in [0, 0, data.len(), data_at, relocs_at, 0] {
                headers.extend_from_slice(&(field as u32).to_le_bytes());
            }
            headers.extend_from_slice(&(relocs.len() as u16).to_le_bytes());
            headers.extend_from_slice(&0u16.to_le_bytes());
            headers.extend_from_slice(&chars.to_le_bytes());
        }
        offset += body.len();
        let mut file = Vec::new();
        file.extend_from_slice(&self.machine.to_le_bytes());
        file.extend_from_slice(&(self.sections.len() as u16).to_le_bytes());
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&(offset as u32).to_le_bytes());
        file.extend_from_slice(&(self.symbols.len() as u32).to_le_bytes());
        file.extend_from_slice(&[0; 4]);
        file.extend_from_slice(&headers);
        file.extend_from_slice(&body);
        for symbol in &self.symbols {
            file.extend_from_slice(symbol);
        }
        file.extend_from_slice(&(4 + self.strings.len() as u32).to_le_bytes());
        file.extend_from_slice(&self.strings);
        file
    }
    fn write(&self, t: &P, name: &str) -> PathBuf {
        let path = t.path(name);
        std::fs::write(&path, self.bytes()).unwrap();
        path
    }
}

/// A function definition auxiliary record (TotalSize `size`).
fn function_aux(size: u32) -> [u8; 18] {
    let mut aux = [0u8; 18];
    aux[4..8].copy_from_slice(&size.to_le_bytes());
    aux
}

/// Run bald as lld-link on `inputs` (entry `main`, console, no default
/// libraries) writing `out`, plus `extra`.
fn lld_link(t: &P, out: &str, inputs: &[&Path], extra: &[&str]) -> (Output, PathBuf) {
    let image = t.path(out);
    let output = bald_as_lld_link(t.dir.path())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["/entry:main", "/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", image.display()))
        .args(inputs)
        .args(extra)
        .output()
        .unwrap();
    (output, image)
}

fn linked(t: &P, out: &str, inputs: &[&Path], extra: &[&str]) -> PathBuf {
    let (output, image) = lld_link(t, out, inputs, extra);
    assert!(output.status.success(), "bald lld-link failed: {}", String::from_utf8_lossy(&output.stderr));
    image
}

/// The image RVAs `lea rax, [rip+X]` instructions (7 bytes each, from the
/// start of `.text`) address.
fn lea_targets(image: &Path, count: usize) -> Vec<u64> {
    let (rva, text) = pe_section(image, b".text");
    (0..count)
        .map(|i| {
            let disp = i32::from_le_bytes(text[7 * i + 3..7 * i + 7].try_into().unwrap());
            (rva as i64 + 7 * (i as i64 + 1) + i64::from(disp)) as u64
        })
        .collect()
}

/// The names in the image's COFF symbol table, in table order.
fn image_symbol_names(image: &Path) -> Vec<String> {
    image_symbols(image).into_iter().map(|(name, _)| name).collect()
}

/// `(name, type)` of each record in the image's COFF symbol table.
fn image_symbols(image: &Path) -> Vec<(String, u16)> {
    let file = std::fs::read(image).unwrap();
    let coff = read_u32(&file, 0x3c) as usize + 4;
    let table = read_u32(&file, coff + 8) as usize;
    let count = read_u32(&file, coff + 12) as usize;
    assert!(table != 0, "no COFF symbol table");
    let strings = table + 18 * count;
    let mut names = Vec::new();
    let mut index = 0;
    while index < count {
        let record = &file[table + 18 * index..table + 18 * index + 18];
        let name = if record[..4] == [0; 4] {
            let at = strings + read_u32(record, 4) as usize;
            let end = file[at..].iter().position(|&byte| byte == 0).unwrap();
            file[at..at + end].to_vec()
        } else {
            record[..8].iter().copied().take_while(|&byte| byte != 0).collect()
        };
        names.push((String::from_utf8(name).unwrap(), u16::from_le_bytes([record[14], record[15]])));
        index += 1 + usize::from(record[17]);
    }
    names
}

/// `main: call a; ret`, plus `d1` (at 5) and a weak external `a` -> `d1`.
fn weak_caller(t: &P, name: &str, fallback: &str) -> PathBuf {
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0xe8, 0, 0, 0, 0, 0xc3, 0xc3, 0xc3], &[(1, 2, REL32)]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    let fallback_index = object.symbol(fallback, 5, 1, 0, EXTERNAL, &[]);
    object.weak("a", fallback_index, 3);
    object.write(t, name)
}

/// A weak external `a` -> `fallback`, defined in its own `.text`.
fn weak_definition(t: &P, name: &str, fallback: &str) -> PathBuf {
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0x90, 0xc3], &[]);
    let fallback_index = object.symbol(fallback, 0, 1, 0, EXTERNAL, &[]);
    object.weak("a", fallback_index, 3);
    object.write(t, name)
}

/// A strong definition of `a`.
fn strong_a(t: &P) -> PathBuf {
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0xcc, 0xcc], &[]);
    object.symbol("a", 0, 1, 0, EXTERNAL, &[]);
    object.write(t, "def.obj")
}

/// Severity: wrong-output (invalid link accepted). LLD's
/// `checkAndSetWeakAlias` (InputFiles.cpp) reports a duplicate symbol when
/// an object's weak external names a different fallback than the weak alias
/// already recorded for a symbol that is *still undefined when that object
/// is read*; a strong definition read later does not undo the error (only
/// one read earlier, making the symbol defined, avoids it). bald checks
/// after the whole link and excuses any name with a strong definition
/// anywhere. Repro: w1.obj (`a` weak -> `d1`), w2.obj (`a` weak -> `d2`),
/// def.obj (strong `a`); `lld-link w1.obj w2.obj def.obj` -> LLD 23 "error:
/// duplicate symbol: a >>> defined at w2.obj"; bald links. (`w1 def w2`
/// links in both.) Offending code: `duplicate_weak_definitions`,
/// crates/bald-pe-write-symbols/src/symbols.rs (`!defined.contains_key`).
#[test]
fn a34_coffin_01_duplicate_weak_aliases_conflict_before_a_later_definition() {
    let t = P::new();
    let w1 = weak_caller(&t, "w1.obj", "d1");
    let w2 = weak_definition(&t, "w2.obj", "d2");
    let def = strong_a(&t);
    linked(&t, "ok.exe", &[&w1, &def, &w2], &[]);
    let (output, _) = lld_link(&t, "dup.exe", &[&w1, &w2, &def], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("duplicate symbol"), "LLD 23 rejects the link: {stderr}");
}

/// `main: lea rax,[rip+x]; lea rax,[rip+y]; lea rax,[rip+z]; ret` with
/// `x`, `y`, `z` undefined.
fn common_user(t: &P) -> PathBuf {
    let mut object = Coff::new(AMD64);
    let mut code = Vec::new();
    for _ in 0..3 {
        code.extend_from_slice(&[0x48, 0x8d, 0x05, 0, 0, 0, 0]);
    }
    code.push(0xc3);
    object.section(".text", TEXT, &code, &[(3, 1, REL32), (10, 2, REL32), (17, 3, REL32)]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    for name in ["x", "y", "z"] {
        object.symbol(name, 0, 0, 0, EXTERNAL, &[]);
    }
    object.write(t, "m.obj")
}

/// An object whose only symbol is the common `name` of `size` bytes.
fn common(t: &P, name: &str, size: u32) -> PathBuf {
    let mut object = Coff::new(AMD64);
    object.symbol(name, size, 0, 0, EXTERNAL, &[]);
    object.write(t, &format!("{name}{size}.obj"))
}

/// Severity: wrong-output (data layout). LLD creates a `CommonChunk` for
/// every common symbol as its object is read and keeps each one that
/// prevailed at that moment (`SymbolTable::addCommon` replaces the symbol
/// when it is new or larger), in input order; a smaller common seen first
/// therefore keeps its own slot after a larger one, or a real definition,
/// takes over the name, and the final common sits where its winning object
/// put it. bald gives each name one block, at the first occurrence, sized
/// to the largest. Repro (all in `.data`, which starts at 0x2000): m.obj
/// referencing x, y, z; commons x(8), x(16), y(8), z(4) in separate objects,
/// linked in that order -> LLD 23 x=0x2010 y=0x2020 z=0x2028, bald x=0x2000
/// y=0x2010 z=0x2018; with x(8), a 4-byte `.data` definition of x, y(8),
/// z(4) -> LLD x=0x2000 y=0x2010 z=0x2018, bald y=0x2008 z=0x2010.
/// Offending code: `collect_commons` and its caller,
/// crates/bald-pe-write-symbols/src/symbols.rs.
#[test]
fn a34_coffin_02_commons_keep_each_chunk_that_once_prevailed() {
    let t = P::new();
    let user = common_user(&t);
    let (x8, x16, y8, z4) = (common(&t, "x", 8), common(&t, "x", 16), common(&t, "y", 8), common(&t, "z", 4));
    let image = linked(&t, "grow.exe", &[&user, &x8, &x16, &y8, &z4], &[]);
    assert_eq!(lea_targets(&image, 3), [0x2010, 0x2020, 0x2028], "LLD 23 addresses of x, y, z");
    let mut definition = Coff::new(AMD64);
    definition.section(".data", DATA, &[0x11; 4], &[]);
    definition.symbol("x", 0, 1, 0, EXTERNAL, &[]);
    let definition = definition.write(&t, "xdef.obj");
    let image = linked(&t, "defined.exe", &[&user, &x8, &definition, &y8, &z4], &[]);
    assert_eq!(lea_targets(&image, 3), [0x2000, 0x2010, 0x2018], "LLD 23 addresses of x, y, z");
}

/// Severity: wrong-output (layout). LLD assigns each output section an RVA
/// aligned only to the section alignment (`Writer::assignAddresses`) and
/// aligns chunks relative to the section start, so an input section whose
/// `IMAGE_SCN_ALIGN_8192BYTES` exceeds the 4 KiB section alignment does not
/// move the output section. bald raises the output section's RVA to the
/// largest input alignment. Repro: `.text` of 0x1008 bytes referencing `d`,
/// `.foo` = an 8-byte data section then an 8-byte 8192-aligned one holding
/// `d`; `lld-link a.obj` -> LLD 23 `.foo` at 0x3000 and `d` at 0x5000; bald
/// `.foo` at 0x4000, `d` at 0x6000 (with `/align:8192` both agree).
/// Offending code: `layout`, crates/bald-pe-image-layout/src/layout.rs
/// (`prepared.sect_align.max(section.align)`).
#[test]
fn a34_coffin_04_large_input_alignment_does_not_move_the_section() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    let mut code = vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3];
    code.resize(0x1008, 0xcc);
    object.section(".text", TEXT, &code, &[(3, 1, REL32)]);
    object.section(".foo", 0xC000_0040, &[0x11; 8], &[]);
    let aligned = object.section(".foo", 0xC0E0_0040, &[0x22; 8], &[]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    object.symbol("d", 0, aligned, 0, EXTERNAL, &[]);
    let input = object.write(&t, "a.obj");
    let image = linked(&t, "a.exe", &[&input], &[]);
    assert_eq!(pe_section(&image, b".foo").0, 0x3000, "LLD 23 `.foo` RVA");
    assert_eq!(lea_targets(&image, 1), [0x5000], "LLD 23 address of d");
}

/// Severity: wrong-output (invalid link accepted). A symbol in section
/// IMAGE_SYM_DEBUG (-2) is not a reference: LLD's `ObjFile::createDefined`
/// returns no symbol for it, so a relocation against it is "relocation
/// against symbol in discarded section", even when another object defines
/// the same name. bald resolves the relocation by name, binding it to the
/// other object's definition. Repro: dbg.obj (`main: lea rax,[rip+dbg]`,
/// `dbg` EXTERNAL in section -2) and def.obj defining `dbg` in `.text`;
/// `lld-link dbg.obj def.obj` -> LLD 23 "error: relocation against symbol
/// in discarded section: dbg"; bald links against def.obj's `dbg`. With
/// `/lldmingw` (or `ld.lld -m i386pep`) LLD links both with and without
/// def.obj and leaves the field 0 (MinGW ignores relocations against
/// discarded symbols); bald binds to def.obj's `dbg`, or fails with
/// "undefined symbol `dbg`".
/// Offending code: `resolve_target`, crates/bald-pe-resolve-target/src/lib.rs
/// (falls through to `resolve_name`).
#[test]
fn a34_coffin_05_debug_section_symbols_do_not_bind_by_name() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3], &[(3, 1, REL32)]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    object.symbol("dbg", 0, -2, 0, EXTERNAL, &[]);
    let user = object.write(&t, "dbg.obj");
    let mut definition = Coff::new(AMD64);
    definition.section(".text", TEXT, &[0xcc], &[]);
    definition.symbol("dbg", 0, 1, 0, EXTERNAL, &[]);
    let definition = definition.write(&t, "def.obj");
    let (output, _) = lld_link(&t, "a.exe", &[&user, &definition], &[]);
    assert!(!output.status.success(), "LLD 23 rejects the relocation against the IMAGE_SYM_DEBUG symbol");
    // MinGW mode ignores relocations against discarded symbols: the field
    // resolves to 0 and the link succeeds, with or without def.obj.
    let image = linked(&t, "m.exe", &[&user, &definition], &["/lldmingw"]);
    assert_eq!(pe_section(&image, b".text").1[3..7], [0; 4], "LLD 23 /lldmingw leaves the field 0");
    linked(&t, "m1.exe", &[&user], &["/lldmingw"]);
}

/// Severity: wrong-output (image symbol table). LLD's
/// `Writer::createSymbolAndStringTable` writes every live defined input
/// symbol except section definitions (`isSectionDefinition`: any STATIC
/// symbol with auxiliary records) and LABEL symbols. bald writes only
/// EXTERNAL and STATIC symbols and recognises section definitions by type 0,
/// so a static function carrying a function-definition aux record (as GNU
/// `as` emits for `.def f; .scl 3; .type 32`) is written and FUNCTION-class
/// `.bf`/`.ef` records are dropped; local (STATIC) absolute symbols, which
/// LLD writes as `DefinedAbsolute` unless named `@feat.00`/`@comp.id`, are
/// dropped too. Repro: `main`, static function `sf` (type 0x20, one function
/// aux), `.bf`/`.ef` (class 101, one aux each), static `sv`, static absolute
/// `@feat.00` and `abs_l`; `lld-link a.obj /debug:dwarf` -> LLD 23 symbols
/// `main .bf .ef sv abs_l`, bald `main sf sv` (the same with GNU as objects
/// under `ld.lld -m i386pep`; a full mingw-w64 CRT link gains 11 static
/// functions such as `__report_error`). Offending code: `symbols`, crates/bald-pe-coff-symtab/src/lib.rs
/// (the storage-class filter).
#[test]
fn a34_coffin_06_image_symbol_table_takes_lld_storage_classes() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0xe8, 0, 0, 0, 0, 0xc3, 0xc3], &[(1, 1, REL32)]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    object.symbol("sf", 5, 1, 0x20, STATIC, &[function_aux(1)]);
    object.symbol(".bf", 5, 1, 0, FUNCTION_CLASS, &[[0; 18]]);
    object.symbol(".ef", 6, 1, 0, FUNCTION_CLASS, &[[0; 18]]);
    object.symbol("sv", 6, 1, 0, STATIC, &[]);
    object.symbol("@feat.00", 0, -1, 0, STATIC, &[]);
    object.symbol("abs_l", 0x55, -1, 0, STATIC, &[]);
    let input = object.write(&t, "a.obj");
    let image = linked(&t, "a.exe", &[&input], &["/debug:dwarf"]);
    assert_eq!(image_symbol_names(&image), ["main", ".bf", ".ef", "sv", "abs_l"], "LLD 23 image symbol table");
}

/// Severity: wrong-output (invalid link accepted). LLD's
/// `Undefined::getDefinedWeakAlias` follows a chain of weak aliases but
/// stops at an anti-dependency alias ("Anti-dependency symbols can't be
/// chained"), leaving the first symbol undefined. bald follows the chain
/// through it. Repro: `main: call a`, `a` weak external (ALIAS) -> `b`, `b`
/// weak external (ANTI_DEPENDENCY, characteristic 4) -> defined `c`;
/// `lld-link a.obj` -> LLD 23 "error: undefined symbol: a"; bald calls `c`.
/// (`a` anti-dependency -> `b` alias -> `c` links in both.) Offending code:
/// `resolve_name`, crates/bald-pe-resolve-target/src/lib.rs, and the weak
/// map built by crates/bald-pe-weak/src/lib.rs (`Selection::names` drops
/// the search kind).
#[test]
fn a34_coffin_07_weak_chains_stop_at_anti_dependencies() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0xe8, 0, 0, 0, 0, 0xc3, 0xc3, 0xc3], &[(1, 4, REL32)]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    let c = object.symbol("c", 6, 1, 0, EXTERNAL, &[]);
    let b = object.weak("b", c, 4);
    object.weak("a", b, 3);
    let input = object.write(&t, "a.obj");
    let (output, _) = lld_link(&t, "a.exe", &[&input], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("undefined symbol"), "LLD 23: undefined symbol a; {stderr}");
}

/// Severity: wrong-output (image symbol table). A weak external whose name
/// also has a strong definition is one symbol in LLD (the definition), so
/// `createSymbolAndStringTable` writes it once. bald writes the strong
/// definition and then the weak name again from its linker-symbol list.
/// Repro: w1.obj (`a` weak -> `d1`), def.obj (strong `a`); `lld-link w1.obj
/// def.obj /debug:dwarf` -> LLD 23 symbols `main d1 a`, bald `main d1 a a`.
/// Offending code: `symbols`, crates/bald-pe-coff-symtab/src/lib.rs (the
/// `weak_symbols` pass does not skip names written as input definitions).
#[test]
fn a34_coffin_08_weak_name_with_a_definition_is_written_once() {
    let t = P::new();
    let w1 = weak_caller(&t, "w1.obj", "d1");
    let def = strong_a(&t);
    let image = linked(&t, "a.exe", &[&w1, &def], &["/debug:dwarf"]);
    assert_eq!(image_symbol_names(&image), ["main", "d1", "a"], "LLD 23 image symbol table");
}

/// Severity: wrong-output (image symbol table order). LLD's
/// `createSymbolAndStringTable` walks each object's symbol list in input
/// order and writes every symbol that resolves to a definition the first
/// time any object names it, whether that object defines it, only
/// references it, or holds a weak alias for it (the alias becomes a copy
/// of its target's `Defined`). bald writes an input definition where its
/// defining object lists it and resolved weak aliases in the name-sorted
/// linker-symbol list after every input symbol. Repro 1: o1.obj (`main`
/// calling undefined `f`, then `g`), o2.obj (`h`, `f`); `lld-link o1.obj
/// o2.obj /debug:dwarf` -> LLD 23 symbols `main f g h`, bald `main g h f`.
/// Repro 2: w1.obj (`main`, `d1`, `a` weak -> `d1`), w2.obj (`d2`, `a` weak
/// -> `d2`); `lld-link w1.obj w2.obj /debug:dwarf /lldmingw` (MinGW allows
/// the duplicate weak alias; `ld.lld -m i386pep` likewise, where the
/// symbol table is on by default and a full mingw-w64 CRT link differs in
/// most of its 600 entries) -> LLD 23 `main d1 a d2`, bald `main d1 d2 a`.
/// Offending code: `symbols`, crates/bald-pe-coff-symtab/src/lib.rs.
#[test]
fn a34_coffin_09_symbols_are_written_where_first_named() {
    let t = P::new();
    let mut first = Coff::new(AMD64);
    first.section(".text", TEXT, &[0xe8, 0, 0, 0, 0, 0xc3, 0xc3], &[(1, 1, REL32)]);
    first.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    first.symbol("f", 0, 0, 0x20, EXTERNAL, &[]);
    first.symbol("g", 6, 1, 0x20, EXTERNAL, &[]);
    let first = first.write(&t, "o1.obj");
    let mut second = Coff::new(AMD64);
    second.section(".text", TEXT, &[0xc3, 0xc3], &[]);
    second.symbol("h", 1, 1, 0x20, EXTERNAL, &[]);
    second.symbol("f", 0, 1, 0x20, EXTERNAL, &[]);
    let second = second.write(&t, "o2.obj");
    let image = linked(&t, "o.exe", &[&first, &second], &["/debug:dwarf"]);
    assert_eq!(image_symbol_names(&image), ["main", "f", "g", "h"], "LLD 23 image symbol table");
    let w1 = weak_caller(&t, "w1.obj", "d1");
    let w2 = weak_definition(&t, "w2.obj", "d2");
    let image = linked(&t, "a.exe", &[&w1, &w2], &["/debug:dwarf", "/lldmingw"]);
    assert_eq!(image_symbol_names(&image), ["main", "d1", "a", "d2"], "LLD 23 image symbol table");
}

/// Severity: wrong-output (valid link rejected). LLD reads `.gfids$y`,
/// `.giats$y`, `.gljmp$y`, `.gehcont$y` (`Writer::getSymbolsFromSections`)
/// and `.sxdata` leniently: an index past the symbol table is skipped with
/// "warning: ignoring invalid symbol table index in section ...", an index
/// naming an auxiliary record (no symbol) is skipped silently, and a section
/// whose size is not a multiple of 4 is ignored with a warning. bald rejects
/// the object. Repro: x64 object with `@feat.00` = 0x800 and a `.gfids$y`
/// holding index 99 (or the index of `.text`'s aux record), `lld-link a.obj
/// /guard:cf` -> LLD 23 links (warning); bald "error: CFG symbol index is out
/// of range" / "CFG metadata references an auxiliary symbol". i386 object
/// with `@feat.00` = 1 and `.sxdata` holding 99 -> LLD links (warning), bald
/// ".sxdata names symbol 99 past the table". Offending code: `reserve`,
/// crates/bald-pe-security/src/lib.rs.
#[test]
fn a34_coffin_10_invalid_guard_and_safeseh_indices_are_ignored() {
    let t = P::new();
    let guarded = |name: &str, machine: u16, table: &str, feature: u32, index: u32| {
        let mut object = Coff::new(machine);
        object.section(".text", TEXT, &[0xc3, 0xc3], &[]);
        let chars = if table == ".sxdata" { 0x200 } else { 0x4030_0040 };
        object.section(table, chars, &index.to_le_bytes(), &[]);
        object.symbol("@feat.00", feature, -1, 0, STATIC, &[]);
        object.symbol(if machine == I386 { "_main" } else { "main" }, 0, 1, 0x20, EXTERNAL, &[]);
        object.symbol("f", 1, 1, 0x20, STATIC, &[]);
        let mut section_aux = [0u8; 18];
        section_aux[..4].copy_from_slice(&2u32.to_le_bytes());
        object.symbol(".text", 0, 1, 0, STATIC, &[section_aux]);
        object.write(&t, name)
    };
    let past = guarded("past.obj", AMD64, ".gfids$y", 0x800, 99);
    linked(&t, "past.exe", &[&past], &["/guard:cf"]);
    let aux = guarded("aux.obj", AMD64, ".gfids$y", 0x800, 4);
    linked(&t, "aux.exe", &[&aux], &["/guard:cf"]);
    let seh = guarded("seh.obj", I386, ".sxdata", 1, 99);
    linked(&t, "seh.exe", &[&seh], &["/machine:x86"]);
}

/// Severity: wrong-output (data layout). LLD merges output sections
/// (`/merge`, and `.bss` into `.data` by default) before addresses are
/// assigned, so every merged chunk is placed after the previous one at its
/// own alignment. bald appends the merged section as a block aligned to its
/// largest member, so a 64-byte-aligned chunk anywhere in `.bss` moves all
/// of `.bss` (likewise `/aligncomm` on a common). Repro: `.data` of 16
/// bytes, `.bss` A (4 bytes, align 4) and `.bss` B (4 bytes, align 64);
/// `lld-link a.obj` -> LLD 23 A=0x2010 B=0x2040, bald A=0x2040 B=0x2080
/// (the same with `.foo` sections and `/merge:.foo=.data`, or a common `x`
/// raised by `/aligncomm:x,6` after a 32-byte `.bss`). Offending code:
/// crates/bald-pe-directory-merge/src/lib.rs (`offset = align(target.size,
/// source_align)` for the whole source section).
#[test]
fn a34_coffin_11_merged_chunks_keep_their_own_alignment() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    let code = [0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3];
    object.section(".text", TEXT, &code, &[(3, 1, REL32), (10, 2, REL32)]);
    object.section(".data", DATA, &[1; 16], &[]);
    let a = object.section(".bss", 0xC030_0080, &[], &[]);
    let b = object.section(".bss", 0xC070_0080, &[], &[]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    object.symbol("A", 0, a, 0, EXTERNAL, &[]);
    object.symbol("B", 0, b, 0, EXTERNAL, &[]);
    let mut bytes = object.bytes();
    // SizeOfRawData of the two uninitialized sections (headers 3 and 4).
    for header in [2, 3] {
        let at = 20 + 40 * header + 16;
        bytes[at..at + 4].copy_from_slice(&4u32.to_le_bytes());
    }
    let input = t.path("a.obj");
    std::fs::write(&input, bytes).unwrap();
    let image = linked(&t, "a.exe", &[&input], &[]);
    assert_eq!(lea_targets(&image, 2), [0x2010, 0x2040], "LLD 23 addresses of A and B");
}

/// Severity: wrong-output (valid link rejected). An initialized-data
/// section with a nonzero SizeOfRawData and PointerToRawData 0 has no file
/// contents; LLVM's `COFFObjectFile::getSectionContents` returns no bytes
/// for it ("a virtual section won't have any in-file content") and LLD
/// writes the section as zeros (GNU ld 2.42 links it too). bald rejects the
/// object. GNU as 2.41.90 writes exactly this for `.section .data,"bw"`
/// followed by `.data` contents in the same file (`.data`, 0xC0500040, 80
/// bytes, no file data), so the GNU personality rejects real objects too. Repro: `.text` plus a `.foo` (0xC0300040) of 4 bytes with no raw
/// data pointer; `lld-link a.obj` -> LLD 23 links (`.foo` zero-filled);
/// bald "initialized section 1 has 4 bytes but no raw-data pointer".
/// Offending code: `CoffObject::parse`, crates/bald-coff/src/lib.rs.
#[test]
fn a34_coffin_12_initialized_section_without_file_data_is_zero_filled() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3], &[(3, 1, REL32)]);
    let foo = object.section(".foo", DATA, &[], &[]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    object.symbol("d", 0, foo, 0, EXTERNAL, &[]);
    let mut bytes = object.bytes();
    bytes[20 + 40 + 16..20 + 40 + 20].copy_from_slice(&4u32.to_le_bytes());
    let input = t.path("a.obj");
    std::fs::write(&input, bytes).unwrap();
    let image = linked(&t, "a.exe", &[&input], &[]);
    assert_eq!(pe_section(&image, b".foo").1[..4], [0; 4]);
}

/// Severity: wrong-output (directives). LLD's `ObjFile::initializeChunks`
/// assigns `directives` for each `.drectve` section it meets, so only the
/// last `.drectve` section of an object takes effect (lld-link and `ld.lld
/// -m i386pep` alike). bald applies every one. Repro: an object with two
/// `.drectve` sections, ` /export:foo` then ` /export:bar`; `lld-link
/// /dll /noentry a.obj` -> LLD 23 exports only `bar`; bald exports `bar`
/// and `foo`. Offending code: `CoffObject::parse`, crates/bald-coff/src/lib.rs
/// (`append_section` for every `.drectve`).
#[test]
fn a34_coffin_13_only_the_last_directive_section_counts() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0xc3, 0xc3, 0xc3], &[]);
    object.section(".drectve", 0xa00, b" /export:foo", &[]);
    object.section(".drectve", 0xa00, b" /export:bar", &[]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    object.symbol("foo", 1, 1, 0x20, EXTERNAL, &[]);
    object.symbol("bar", 2, 1, 0x20, EXTERNAL, &[]);
    let input = object.write(&t, "a.obj");
    let image = t.path("a.dll");
    let output = bald_as_lld_link(t.dir.path())
        .env("BALD_CACHE", "0")
        .args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(format!("/out:{}", image.display()))
        .arg(&input)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let file = std::fs::read(&image).unwrap();
    let coff = read_u32(&file, 0x3c) as usize + 4;
    let export_rva = read_u32(&file, coff + 20 + 112) as u64;
    let (rdata, contents) = pe_section(&image, b".rdata");
    let directory = (export_rva - rdata) as usize;
    assert_eq!(read_u32(&contents, directory + 24), 1, "LLD 23 exports only `bar`");
}

/// Severity: wrong-output (image symbol table, low). A resolved weak alias
/// is, in LLD, a byte copy of its target's `Defined` (`resolveWeakAlias`
/// memcpys the symbol and keeps only the name), so its image symbol record
/// carries the target's COFF type. bald writes the weak external's own
/// type. GCC's `__attribute__((weak)) int weakf(void) {...}` makes exactly
/// this: GNU as emits `weakf` (type 0x20, WEAK_EXTERNAL) -> `.weak.weakf.main`
/// (type 0); `ld.lld -m i386pep` -> LLD 23 `weakf` type 0, bald 0x20. Repro:
/// `main` calling `a`, `a` weak external of type 0x20 -> `d1` (type 0);
/// `lld-link a.obj /debug:dwarf` -> LLD 23 `a` type 0, bald 0x20. Offending
/// code: `symbols`, crates/bald-pe-coff-symtab/src/lib.rs (`weak_symbols`
/// takes `symbol.sym_type` of the weak record).
#[test]
fn a34_coffin_14_weak_alias_symbols_take_the_target_type() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0xe8, 0, 0, 0, 0, 0xc3, 0xc3, 0xc3], &[(1, 2, REL32)]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    let d1 = object.symbol("d1", 5, 1, 0, EXTERNAL, &[]);
    let mut aux = [0u8; 18];
    aux[..4].copy_from_slice(&d1.to_le_bytes());
    aux[4..8].copy_from_slice(&1u32.to_le_bytes());
    object.symbol("a", 0, 0, 0x20, WEAK_EXTERNAL, &[aux]);
    let input = object.write(&t, "a.obj");
    let image = linked(&t, "a.exe", &[&input], &["/debug:dwarf"]);
    let symbols = image_symbols(&image);
    let weak = symbols.iter().find(|(name, _)| name == "a").expect("`a` in the symbol table");
    assert_eq!(weak.1, 0, "LLD 23 gives `a` its target's type: {symbols:?}");
}

/// Severity: wrong-output (layout). LLD keys output sections by name *and*
/// characteristics (`Writer::createSections`): only an input section whose
/// characteristics match a well-known section's (`.text` = code|read|
/// execute, `.bss` = uninitialized|read|write, ...) joins it at that
/// section's fixed place; a `.text` flagged code + initialized data or a
/// `.bss` flagged initialized data becomes a separate output section placed
/// with the custom sections, in name order after the well-known ones. bald
/// splits them out but keeps them at the well-known position. Repro: `.text`
/// flagged 0x60500060 (entry `main`) and an `.rdata`; `lld-link a.obj` ->
/// LLD 23 `.rdata` 0x1000, `.text` 0x2000; bald `.text` 0x1000, `.rdata`
/// 0x2000. With a normal `.text`, a second `.text` (0x60500060) and
/// `.rdata`: LLD `.text .rdata .text`, bald `.text .text .rdata`; `.bss`
/// flagged 0xC0300040 with data under `ld.lld -m i386pep`: LLD puts it after
/// `.rdata`/`.buildid`, bald right after `.text`. Offending code:
/// `output_order_with_text`, crates/bald-pe-write-prepare/src/synthetics.rs.
#[test]
fn a34_coffin_15_variant_flagged_standard_names_sort_with_custom_sections() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", 0x6050_0060, &[0xc3], &[]);
    object.section(".rdata", 0x4030_0040, &[0x11; 4], &[]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    let input = object.write(&t, "a.obj");
    let image = linked(&t, "a.exe", &[&input], &["/opt:noref"]);
    assert_eq!((pe_section(&image, b".rdata").0, pe_section(&image, b".text").0), (0x1000, 0x2000), "LLD 23 RVAs");
}

/// Severity: wrong-output (valid link rejected). In MinGW mode LLD ignores
/// relocations whose target is a symbol in a discarded section
/// (`maybeReportRelocationToDiscarded` returns early `if (isMinGW)`; GCC
/// objects keep such leftovers): the field gets 0. bald treats a symbol
/// defined in a dropped IMAGE_SCN_LNK_INFO section as undefined and fails.
/// Repro: `main: lea rax,[rip+d]` with `d` in a `.foo` flagged
/// LNK_INFO|initialized data (0xC0000240); `lld-link /lldmingw a.obj` (or
/// `ld.lld -m i386pep`) -> LLD 23 links, field 0; bald "undefined symbol
/// `d`". (Plain lld-link rejects it in both, as "relocation against symbol
/// in discarded section".) Offending code: relocation target resolution for
/// dropped sections, crates/bald-pe-resolve-target/src/lib.rs (and the
/// undefined-symbol check before it).
#[test]
fn a34_coffin_16_mingw_ignores_relocations_against_dropped_info_sections() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3], &[(3, 1, REL32)]);
    let info = object.section(".foo", 0xC000_0240, &[0x11; 8], &[]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    object.symbol("d", 0, info, 0, EXTERNAL, &[]);
    let input = object.write(&t, "a.obj");
    let image = linked(&t, "a.exe", &[&input], &["/lldmingw"]);
    assert_eq!(pe_section(&image, b".text").1[3..7], [0; 4], "LLD 23 leaves the field 0");
}

/// Severity: crash. With an image symbol table (`ld.lld -m i386pep`, which
/// writes one by default, or `lld-link /lldmingw /debug:dwarf`), an object
/// whose `.data` sections are an uninitialized one followed by an
/// initialized one (two `.data` output sections) panics with "attempt to
/// subtract with overflow" at crates/bald-pe-coff-symtab/src/lib.rs:297
/// (`rva - base` in `symbols`' `place` closure: a linker definition's RVA
/// lies below the start of the output section it names). LLD 23 links it
/// (`.data` 0x4000 holding the 8 initialized bytes, `.data` 0x5000 of 0x40).
/// Repro: `.text` (`main`), `.data` 0xC0000080 of 64 bytes, `.data`
/// 0xC0000040 of 8 bytes; `ld.lld -m i386pep -e main a.obj`. Offending code:
/// `symbols`, crates/bald-pe-coff-symtab/src/lib.rs.
#[test]
fn a34_coffin_17_split_data_sections_do_not_crash_the_symbol_table() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0xc3], &[]);
    object.section(".data", 0xC000_0080, &[], &[]);
    object.section(".data", 0xC000_0040, &[0x22; 8], &[]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    let mut bytes = object.bytes();
    bytes[20 + 40 + 16..20 + 40 + 20].copy_from_slice(&64u32.to_le_bytes());
    let input = t.path("a.obj");
    std::fs::write(&input, bytes).unwrap();
    linked(&t, "a.exe", &[&input], &["/lldmingw", "/debug:dwarf"]);
}

/// Count the section headers called `name`.
fn section_count(image: &Path, name: &[u8]) -> usize {
    let file = std::fs::read(image).unwrap();
    let coff = read_u32(&file, 0x3c) as usize + 4;
    let count = u16::from_le_bytes([file[coff + 2], file[coff + 3]]) as usize;
    let optional = u16::from_le_bytes([file[coff + 16], file[coff + 17]]) as usize;
    (0..count)
        .map(|index| coff + 20 + optional + 40 * index)
        .filter(|&header| {
            let raw = &file[header..header + 8];
            &raw[..raw.iter().position(|&byte| byte == 0).unwrap_or(8)] == name
        })
        .count()
}

/// Severity: wrong-output (layout). GNU ld's default i386pep script places
/// input sections by name (`.data : { *(.data) *(.data2) *(SORT(.data$*))
/// ... }`), so every input `.data` lands in the one `.data` output section,
/// whatever its flags; an uninitialized `.data` input just contributes
/// zeros. bald's GNU personality splits `.data` inputs with different
/// content flags into two `.data` output sections (LLD's rule). Repro:
/// `.text` (`main: lea rax,[rip+d]`), `.data` 0xC0000080 of 64 bytes, then
/// `.data` 0xC0000040 of 8 bytes holding `d`; `x86_64-w64-mingw32-ld -e
/// main a.obj` (GNU ld 2.41.90; the script rule is the same in 2.44) -> one
/// `.data` of 0x48 bytes, `d` at `.data`+0x40; bald writes `.data` (0x40)
/// and `.data` (8). Offending code: GNU placement of same-named inputs,
/// crates/bald-pe-section-discovery/src/lib.rs (`gnu_placement`).
#[test]
fn a34_coffin_18_gnu_collects_every_data_input_into_one_section() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    object.section(".text", TEXT, &[0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3], &[(3, 1, REL32)]);
    object.section(".data", 0xC000_0080, &[], &[]);
    let data = object.section(".data", 0xC000_0040, &[0x22; 8], &[]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    object.symbol("d", 0, data, 0, EXTERNAL, &[]);
    let mut bytes = object.bytes();
    bytes[20 + 40 + 16..20 + 40 + 20].copy_from_slice(&64u32.to_le_bytes());
    let input = t.path("a.obj");
    std::fs::write(&input, bytes).unwrap();
    let image = t.path("a.exe");
    let output = std::process::Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "-m", "i386pep", "-e", "main", "-o"])
        .arg(&image)
        .arg(&input)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(section_count(&image, b".data"), 1, "GNU ld writes one `.data`");
    assert_eq!(lea_targets(&image, 1)[0], pe_section(&image, b".data").0 + 0x40, "GNU ld: d at .data+0x40");
}

/// The section header names, in header order.
fn section_names(image: &Path) -> Vec<String> {
    let file = std::fs::read(image).unwrap();
    let coff = read_u32(&file, 0x3c) as usize + 4;
    let count = u16::from_le_bytes([file[coff + 2], file[coff + 3]]) as usize;
    let optional = u16::from_le_bytes([file[coff + 16], file[coff + 17]]) as usize;
    (0..count)
        .map(|index| {
            let header = coff + 20 + optional + 40 * index;
            let raw = &file[header..header + 8];
            String::from_utf8(raw[..raw.iter().position(|&byte| byte == 0).unwrap_or(8)].to_vec()).unwrap()
        })
        .collect()
}

/// Severity: wrong-output (layout). GNU ld places an orphan section (one
/// the default script does not name) after the output section of its kind
/// (pep.em `place_orphan` with the `.text`, `.rdata`, `.data`, `.bss`
/// holds): code after `.text`, writable data after `.data`, read-only data
/// after `.rdata`, uninitialized data after `.bss`. bald's GNU personality
/// lists custom sections in name order after `.rdata`, and `.bss` after
/// them. Repro: `.text` (`main`), `.data`, `.rdata`, `.bss` and orphans
/// `.zcode` (code), `.brdata` (read-only), `.adata` (writable), `.cbss`
/// (uninitialized), all referenced; `x86_64-w64-mingw32-ld -e main a.obj`
/// (GNU ld 2.41.90; the same with GNU as objects) -> `.text .zcode .data
/// .adata .rdata .brdata .bss .cbss`; bald `.text .data .rdata .zcode
/// .brdata .adata .cbss .bss`. Offending code: GNU output order for
/// custom sections, crates/bald-pe-write-prepare/src/synthetics.rs
/// (`output_order_with_text`) / crates/bald-pe-section-discovery.
#[test]
fn a34_coffin_19_gnu_orphans_follow_the_section_of_their_kind() {
    let t = P::new();
    let mut object = Coff::new(AMD64);
    let mut code = Vec::new();
    let mut relocs = Vec::new();
    for index in 0..7u32 {
        relocs.push((7 * index + 3, index + 1, REL32));
        code.extend_from_slice(&[0x48, 0x8d, 0x05, 0, 0, 0, 0]);
    }
    code.push(0xc3);
    object.section(".text", TEXT, &code, &relocs);
    let sections = [
        (".data", DATA, 4),
        (".rdata", 0x4030_0040, 4),
        (".bss", 0xC030_0080, 0),
        (".zcode", TEXT, 1),
        (".brdata", 0x4030_0040, 4),
        (".adata", DATA, 4),
        (".cbss", 0xC030_0080, 0),
    ];
    for (name, chars, size) in sections {
        object.section(name, chars, &vec![0x11; size], &[]);
    }
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    for (index, (name, ..)) in sections.iter().enumerate() {
        object.symbol(&format!("s{}", &name[1..]), 0, index as i16 + 2, 0, EXTERNAL, &[]);
    }
    let mut bytes = object.bytes();
    for header in [3, 7] {
        bytes[20 + 40 * header + 16..20 + 40 * header + 20].copy_from_slice(&8u32.to_le_bytes());
    }
    let input = t.path("a.obj");
    std::fs::write(&input, bytes).unwrap();
    let image = t.path("a.exe");
    let output = std::process::Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "-m", "i386pep", "-e", "main", "-o"])
        .arg(&image)
        .arg(&input)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let named = [".text", ".zcode", ".data", ".adata", ".rdata", ".brdata", ".bss", ".cbss"];
    let order: Vec<String> = section_names(&image).into_iter().filter(|name| named.contains(&name.as_str())).collect();
    assert_eq!(order, named, "GNU ld 2.41.90 section order");
}

/// VirtualSize of the first section header called `name`.
fn virtual_size(image: &Path, name: &[u8]) -> u32 {
    let file = std::fs::read(image).unwrap();
    let coff = read_u32(&file, 0x3c) as usize + 4;
    let count = u16::from_le_bytes([file[coff + 2], file[coff + 3]]) as usize;
    let optional = u16::from_le_bytes([file[coff + 16], file[coff + 17]]) as usize;
    (0..count)
        .map(|index| coff + 20 + optional + 40 * index)
        .find(|&header| {
            let raw = &file[header..header + 8];
            &raw[..raw.iter().position(|&byte| byte == 0).unwrap_or(8)] == name
        })
        .map(|header| read_u32(&file, header + 8))
        .unwrap()
}

/// Severity: wrong-output (code layout). LLD adds ARM64 range-extension
/// thunks only for branches that are actually out of range once addresses
/// are assigned (`Writer::createThunks`, iterated to a fixed point). bald
/// reserves a thunk island for every branch whose *estimated* image span
/// (all output sections, each charged a full section-alignment quantum)
/// could exceed its range, and keeps the island even when the branch then
/// reaches its target directly, so small conditional branches (TBZ/TBNZ
/// ±32 KiB, B.cond/CBZ ±1 MiB) to external symbols grow `.text` and shift
/// everything after them in ordinary images. Repro: t.obj `main: tbz x0,
/// #3, efunc; ret` (IMAGE_REL_ARM64_BRANCH14 to external `efunc`) plus a
/// 32 KiB `.data`, b.obj `efunc: ret`; `lld-link /machine:arm64 t.obj
/// b.obj` (16-byte-aligned `.text` inputs) -> LLD 23 `.text` of 0x14 bytes
/// (`efunc` at +0x10); bald 0x24 (a 12-byte `adrp/add/br` island after
/// `main`, `efunc` at +0x20). The
/// same happens under `ld.lld -m arm64pe` with smaller inputs, as its
/// `.rdata`/`.buildid` add to the estimate. Offending code: `sites` and
/// `place`, crates/bald-pe-range-thunks/src/lib.rs.
#[test]
fn a34_coffin_20_arm64_thunks_only_for_branches_out_of_range() {
    let t = P::new();
    for (instruction, relocation, data_size) in [
        (0x36180000u32, 0x10, 0x8000),  // TBZ, 16-bit byte offset
        (0x54000000u32, 0xf, 0x100000), // B.cond, 21-bit byte offset
        (0xb4000000u32, 0xf, 0x100000), // CBZ, 21-bit byte offset
    ] {
        let mut first = Coff::new(0xaa64);
        let code = [instruction.to_le_bytes(), 0xd65f03c0u32.to_le_bytes()].concat();
        first.section(".text", TEXT, &code, &[(0, 1, relocation)]);
        first.section(".data", DATA, &vec![0; data_size], &[]);
        first.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
        first.symbol("efunc", 0, 0, 0x20, EXTERNAL, &[]);
        let first = first.write(&t, "t.obj");
        let mut second = Coff::new(0xaa64);
        second.section(".text", TEXT, &0xd65f03c0u32.to_le_bytes(), &[]);
        second.symbol("efunc", 0, 1, 0x20, EXTERNAL, &[]);
        let second = second.write(&t, "b.obj");
        let image = linked(&t, "a.exe", &[&first, &second], &["/machine:arm64"]);
        assert_eq!(virtual_size(&image, b".text"), 20, "LLD 23 adds no thunk for {instruction:#x}");
    }
}

#[test]
fn a34_coffin_20_arm64_thunk_growth_rechecks_direct_branches() {
    let t = P::new();
    let mut object = Coff::new(0xaa64);
    object.section(
        ".text$a",
        TEXT,
        &[0x36180000u32.to_le_bytes(), 0xd65f03c0u32.to_le_bytes()].concat(),
        &[(0, 1, 0x10)],
    );
    let mut middle = vec![0; 32728];
    middle[..4].copy_from_slice(&0x36180000u32.to_le_bytes());
    object.section(".text$b", TEXT, &middle, &[(0, 2, 0x10)]);
    let mut near = vec![0; 16];
    near[12..16].copy_from_slice(&0xd65f03c0u32.to_le_bytes());
    object.section(".text$c", TEXT, &near, &[]);
    let mut far = vec![0; 20];
    far[16..20].copy_from_slice(&0xd65f03c0u32.to_le_bytes());
    object.section(".text$d", TEXT, &far, &[]);
    object.symbol("main", 0, 1, 0x20, EXTERNAL, &[]);
    object.symbol("near", 12, 3, 0x20, EXTERNAL, &[]);
    object.symbol("far", 16, 4, 0x20, EXTERNAL, &[]);
    let input = object.write(&t, "growth.obj");
    let image = linked(&t, "growth.exe", &[&input], &["/machine:arm64"]);
    let (_, text) = pe_section(&image, b".text");
    // near is initially +32764 from main. The required far island moves it
    // out of reach, so the second planning pass also adds main's island.
    assert_eq!(text.as_chunks::<4>().0.iter().filter(|&&word| word == 0xd61f0200u32.to_le_bytes()).count(), 2);
}

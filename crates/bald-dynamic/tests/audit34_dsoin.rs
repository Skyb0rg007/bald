//! Round-34 audit (DSOIN): shared-library inputs with unusual `.dynsym` shapes.

use bald_dynamic::SharedObject;
use bald_elf_abi::{Ehdr, Shdr, Sym};
use bald_elf_types::{DT_SONAME, SHT_DYNAMIC, SHT_DYNSYM, SHT_STRTAB};
use bald_input_storage::LinkStorage;
use bytemuck::Zeroable;

/// An x86-64 `ET_DYN` whose `.dynsym` holds the null entry and two global
/// functions, `fa` (index 1) and `fb` (index 2), with the given `sh_info`.
fn library(first_global: u32) -> Vec<u8> {
    let mut header = Ehdr::zeroed();
    header.e_ident[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    header.e_type = 3;
    header.e_machine = 62;
    header.e_version = 1;
    header.e_ehsize = 64;
    header.e_shoff = 64;
    header.e_shentsize = 64;
    header.e_shnum = 3;
    let strings = b"\0fa\0fb\0";
    let mut sections = [Shdr::zeroed(); 3];
    sections[1].sh_type = SHT_STRTAB;
    sections[1].sh_offset = 256;
    sections[1].sh_size = strings.len() as u64;
    sections[2].sh_type = SHT_DYNSYM;
    sections[2].sh_offset = 272;
    sections[2].sh_size = 72;
    sections[2].sh_entsize = 24;
    sections[2].sh_info = first_global;
    sections[2].sh_link = 1;
    let mut bytes = bytemuck::bytes_of(&header).to_vec();
    bytes.extend_from_slice(bytemuck::cast_slice(&sections));
    bytes.extend_from_slice(strings);
    bytes.resize(272, 0);
    bytes.extend_from_slice(bytemuck::bytes_of(&Sym::zeroed()));
    for name in [1, 4] {
        let mut symbol = Sym::zeroed();
        symbol.st_name = name;
        symbol.st_info = 0x12; // STB_GLOBAL, STT_FUNC
        symbol.st_shndx = 0xfff1;
        symbol.st_value = 0x1000 + u64::from(name);
        bytes.extend_from_slice(bytemuck::bytes_of(&symbol));
    }
    bytes
}

/// Severity: wrong-output (binding to a symbol the references do not see).
///
/// GNU ld 2.42/2.44 (`elf_link_add_object_symbols`: `extsymoff = sh_info`
/// for a dynamic object) and LLD 23 (`SharedFile::parse` walks
/// `getGlobalELFSyms`, from `firstGlobal = sh_info`) read a shared library's
/// symbols from `.dynsym`'s `sh_info` onwards: a `STB_GLOBAL` entry in the
/// local part is ignored, so `call fa` against such a library reports
/// "undefined reference to `fa'" in both.
///
/// Repro: a library whose `.dynsym` has `sh_info = 2` with `fa` at index 1;
/// `ld c.o lib.so` / `ld.lld c.o lib.so` fail, bald (both personalities)
/// binds `fa` and emits a `JUMP_SLOT` for it.
///
/// Offending code: `crates/bald-dynamic/src/lib.rs`
/// `SharedObject::parse_with_policy` (the `.dynsym` loop starts at index 1,
/// not `sh_info`).
#[test]
fn globals_before_dynsym_sh_info_are_not_definitions() {
    let bytes = library(2);
    for lld in [false, true] {
        let storage = LinkStorage::new();
        let dso = SharedObject::parse_with_policy(&storage, "lib.so".into(), b"lib.so", &bytes, false, lld).unwrap();
        assert!(dso.defs.contains_key(b"fb".as_slice()), "lld={lld}: fb follows sh_info and is exported");
        assert!(
            !dso.defs.contains_key(b"fa".as_slice()),
            "lld={lld}: fa sits in the local part of .dynsym (index 1 < sh_info 2); GNU ld and LLD ignore it"
        );
    }
}

/// Severity: accepts-invalid (low).
///
/// LLD 23 (`ELFFileBase::init`) refuses a symbol table whose `sh_info` is 0
/// or beyond its symbol count: "invalid sh_info in symbol table" (the null
/// entry is always local). bald's ld.lld personality rejects `sh_info` past
/// the end but accepts 0.
///
/// Repro: a library whose `.dynsym` has `sh_info = 0`; `ld.lld c.o lib.so`
/// fails, bald as `ld.lld` links.
///
/// Offending code: `crates/bald-dynamic/src/lib.rs`
/// `SharedObject::parse_with_policy` (`sh_info > count` is the only check).
#[test]
fn lld_refuses_dynsym_sh_info_zero() {
    let bytes = library(0);
    let storage = LinkStorage::new();
    assert!(
        SharedObject::parse_with_policy(&storage, "lib.so".into(), b"lib.so", &bytes, false, true).is_err(),
        "LLD 23 refuses .dynsym sh_info 0 (invalid sh_info in symbol table)"
    );
}

/// [`library`] plus a `.dynamic` holding `DT_SONAME` at `.dynstr` offset
/// `soname` (0 is the empty string).
fn library_with_soname(soname: u64) -> Vec<u8> {
    let mut bytes = library(1);
    let dynamic_at = bytes.len() as u64;
    for (tag, value) in [(DT_SONAME, soname), (0, 0)] {
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    let mut section = Shdr::zeroed();
    section.sh_type = SHT_DYNAMIC;
    section.sh_offset = dynamic_at;
    section.sh_size = 32;
    section.sh_entsize = 16;
    section.sh_link = 1;
    let shoff = bytes.len() as u64;
    let headers: Vec<u8> = bytes[64..64 + 3 * 64].to_vec();
    bytes.extend_from_slice(&headers);
    bytes.extend_from_slice(bytemuck::bytes_of(&section));
    bytes[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
    bytes[0x3c..0x3e].copy_from_slice(&4u16.to_le_bytes());
    bytes
}

/// Severity: wrong-output (an empty `DT_NEEDED` the loader cannot open).
///
/// GNU ld 2.42/2.44 treat a shared library's empty `DT_SONAME` as no
/// soname: the output's `DT_NEEDED` is the name the library was given by
/// (`./libse.so`, or `libse.so` for `-lse`). bald's GNU personality records
/// an empty `DT_NEEDED`. (LLD 23 records the empty string, which bald's
/// ld.lld personality matches.)
///
/// Repro: patch a library's `DT_SONAME` to `.dynstr` offset 0;
/// `ld c.o ./libse.so` → `DT_NEEDED [./libse.so]` in GNU ld, `[]` in bald.
///
/// Offending code: `crates/bald-dynamic/src/lib.rs`
/// `SharedObject::parse_with_policy` (`DT_SONAME` arm keeps an empty value).
#[test]
fn gnu_empty_soname_falls_back_to_the_file_name() {
    let bytes = library_with_soname(0);
    let storage = LinkStorage::new();
    let gnu =
        SharedObject::parse_with_policy(&storage, "./libse.so".into(), b"./libse.so", &bytes, false, false).unwrap();
    assert_eq!(gnu.soname, b"./libse.so", "GNU ld uses the file name for an empty DT_SONAME");
    let lld =
        SharedObject::parse_with_policy(&storage, "./libse.so".into(), b"./libse.so", &bytes, false, true).unwrap();
    assert_eq!(lld.soname, b"", "LLD 23 keeps the empty DT_SONAME");
    let named = library_with_soname(1);
    let gnu =
        SharedObject::parse_with_policy(&storage, "./libse.so".into(), b"./libse.so", &named, false, false).unwrap();
    assert_eq!(gnu.soname, b"fa");
}

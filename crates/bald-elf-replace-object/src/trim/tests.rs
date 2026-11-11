use super::trimmed;
use crate::{Copies, Object};
use bald_elf_replace_elf::{Elf, Rela, Section, Symbol};
use bald_elf_types::{
    EM_RISCV, EM_X86_64, ET_REL, R_RISCV_64, R_RISCV_ALIGN, R_RISCV_BRANCH, R_RISCV_NONE, SHF_ALLOC, SHF_EXECINSTR,
    SHT_PROGBITS, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
};

const NAMES: &[u8] = b"\0.text\0.rela.text\0.data\0.rela.data\0.symtab\0.strtab\0.shstrtab\0";
const STRINGS: &[u8] = b"\0f\0g\0";

/// The symbols every test object has: the null one, the section symbols of
/// `.text` and `.data`, then the globals `f` and `g` in `.text`, each
/// given by its value and size.
fn symbols(f: (u64, u64), g: (u64, u64)) -> Vec<Symbol> {
    let section = |shndx| Symbol { info: 3, shndx, ..Symbol::default() };
    let global = |name, (value, size)| Symbol { name, info: 0x12, shndx: 1, value, size, ..Symbol::default() };
    vec![Symbol::default(), section(1), section(3), global(1, f), global(3, g)]
}

/// A section: its name, type, flags, bytes, link and info, alignment and
/// entry size.
type Body = (u32, u32, u64, Vec<u8>, (u32, u32), u64, u64);

/// A relocatable object of `machine`: `.text` of `code`, aligned to
/// `align`, with `relocations`; eight bytes of `.data` with `pointers`.
fn object(
    machine: u16,
    (code, align): (&[u8], u64),
    relocations: &[Rela],
    pointers: &[Rela],
    symbols: &[Symbol],
) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    out[16..18].copy_from_slice(&ET_REL.to_le_bytes());
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&8u16.to_le_bytes());
    out[62..64].copy_from_slice(&7u16.to_le_bytes());
    let records = |records: &[Rela]| records.iter().flat_map(|rela| rela.encode()).collect::<Vec<u8>>();
    let table: Vec<u8> = symbols.iter().flat_map(|symbol| symbol.encode()).collect();
    let bodies: [Body; 7] = [
        (1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, code.to_vec(), (0, 0), align, 0),
        (7, SHT_RELA, 0, records(relocations), (5, 1), 8, 24),
        (18, SHT_PROGBITS, SHF_ALLOC, vec![0; 8], (0, 0), 8, 0),
        (24, SHT_RELA, 0, records(pointers), (5, 3), 8, 24),
        (35, SHT_SYMTAB, 0, table, (6, 3), 8, 24),
        (43, SHT_STRTAB, 0, STRINGS.to_vec(), (0, 0), 1, 0),
        (51, SHT_STRTAB, 0, NAMES.to_vec(), (0, 0), 1, 0),
    ];
    let mut headers = vec![Section::default()];
    for (name, kind, flags, body, (link, info), align, entsize) in bodies {
        out.resize(out.len().next_multiple_of(8), 0);
        let (offset, size) = (out.len() as u64, body.len() as u64);
        out.extend_from_slice(&body);
        headers.push(Section { name, kind, flags, addr: 0, offset, size, link, info, align, entsize });
    }
    out.resize(out.len().next_multiple_of(8), 0);
    let shoff = out.len() as u64;
    out[40..48].copy_from_slice(&shoff.to_le_bytes());
    out.extend(headers.iter().flat_map(|header| header.encode()));
    out
}

fn padding(offset: u64, addend: i64) -> Rela {
    Rela { offset, sym: 0, kind: R_RISCV_ALIGN, addend }
}

/// Two bytes of code, padding to four that all stays, four bytes of code,
/// padding to eight that all goes, and `f`: four bytes more.
fn padded() -> Vec<u8> {
    let mut code = vec![0x05, 0x05, 0x01, 0x00, 0x93, 0x05, 0x10, 0x00];
    code.extend_from_slice(&[0x13, 0, 0, 0, 0x01, 0, 0x33, 0x05, 0xb5, 0x00]);
    code
}

#[test]
fn padding_a_link_trims_goes_and_what_follows_it_moves_up() {
    let code = padded();
    let relocations = [padding(2, 2), padding(8, 6), Rela { offset: 14, sym: 4, kind: R_RISCV_BRANCH, addend: 0 }];
    // A pointer to `.text + 14`, and one to `g + 14`.
    let pointers = [
        Rela { offset: 0, sym: 1, kind: R_RISCV_64, addend: 14 },
        Rela { offset: 0, sym: 4, kind: R_RISCV_64, addend: 14 },
    ];
    let data = object(EM_RISCV, (&code, 8), &relocations, &pointers, &symbols((14, 4), (0, 18)));
    let copy = trimmed(&data).unwrap().expect("padding to trim");
    assert_eq!(copy.len(), data.len());
    let elf = Elf::parse(&copy).unwrap();
    let mut kept = code[..8].to_vec();
    kept.extend_from_slice(&code[14..]);
    assert_eq!(elf.bytes(1).unwrap(), kept);
    let moved = elf.relas(2).unwrap();
    let none = |offset| Rela { offset, sym: 0, kind: R_RISCV_NONE, addend: 0 };
    assert_eq!(moved, [none(2), none(8), Rela { offset: 8, sym: 4, kind: R_RISCV_BRANCH, addend: 0 }]);
    // A section symbol's addend names a place, which moved; a global's is
    // arithmetic on its address.
    let pointers = elf.relas(4).unwrap();
    assert_eq!((pointers[0].addend, pointers[1].addend), (8, 14));
    let symbols = elf.symbols(5).unwrap();
    assert_eq!((symbols[3].value, symbols[3].size), (8, 4));
    assert_eq!((symbols[4].value, symbols[4].size), (0, 12));
    // The object a patch lays out is the copy, known by the file's bytes.
    let copies = Copies::default();
    let parsed = Object::parse_in(&data, &copies).unwrap();
    assert_eq!(parsed.elf.sections[1].size, 12);
    assert_eq!(parsed.identity, data.as_ptr() as usize);
    assert_eq!(Object::parse_in(&data, &copies).unwrap().elf.bytes(1).unwrap(), kept);
}

#[test]
fn the_part_of_a_padding_that_stays_is_written_as_whole_instructions() {
    // Four bytes of code, then padding to eight as `c.nop; nop`: the four
    // bytes that stay would end inside the `nop`.
    let code = [0x93, 0x05, 0x10, 0x00, 0x01, 0x00, 0x13, 0x00, 0x00, 0x00, 0x82, 0x80];
    let data = object(EM_RISCV, (&code, 8), &[padding(4, 6)], &[], &symbols((10, 2), (0, 4)));
    let copy = trimmed(&data).unwrap().expect("padding to trim");
    let elf = Elf::parse(&copy).unwrap();
    assert_eq!(elf.bytes(1).unwrap(), [0x93, 0x05, 0x10, 0x00, 0x13, 0x00, 0x00, 0x00, 0x82, 0x80]);
    assert_eq!(elf.symbols(5).unwrap()[3].value, 8);
}

#[test]
fn padding_that_all_stays_and_other_machines_need_no_copy() {
    let code = padded();
    let data = object(EM_RISCV, (&code[..8], 4), &[padding(2, 2)], &[], &symbols((4, 4), (0, 2)));
    assert_eq!(trimmed(&data), Ok(None));
    let data = object(EM_X86_64, (&code, 8), &[padding(8, 6)], &[], &symbols((14, 4), (0, 18)));
    assert_eq!(trimmed(&data), Ok(None));
}

#[test]
fn padding_no_assembler_writes_is_refused() {
    let code = padded();
    let symbols = symbols((14, 4), (0, 18));
    // A section placed on four bytes cannot say how eight are reached.
    let data = object(EM_RISCV, (&code, 4), &[padding(8, 6)], &[], &symbols);
    assert!(trimmed(&data).unwrap_err().contains("less aligned"));
    // Padding past the section's end, and a relocation in what goes.
    let data = object(EM_RISCV, (&code, 8), &[padding(16, 6)], &[], &symbols);
    assert!(trimmed(&data).unwrap_err().contains("malformed"));
    let inside = Rela { offset: 10, sym: 4, kind: R_RISCV_BRANCH, addend: 0 };
    let data = object(EM_RISCV, (&code, 8), &[padding(8, 6), inside], &[], &symbols);
    assert!(trimmed(&data).unwrap_err().contains("in alignment padding"));
}

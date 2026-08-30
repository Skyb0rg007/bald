use anyhow::{Context, Result, bail};

use bald_elf::{SHN_COMMON, SHN_UNDEF, SHT_STRTAB, SHT_SYMTAB, STB_WEAK};
#[cfg(test)]
use bald_elf::{SHN_XINDEX, SHT_PROGBITS};
use bald_elf_abi::Sym;
use bald_elf64_view::Elf64View;
use bald_input_elf32 as elf32;
use bald_input_name::{NameHashKeys, c_str_hash2, name_bytes_hash, name_confirm};
use bald_input_storage::{LinkStorage, arena_slice_uninit, arena_slice_zeroed};
use bald_input_types::{GsymMeta, LazySym};
use bald_parallel_write::assume_init_prefix;

fn validate_elf_string_table(name: &str, table: &[u8], what: &str) -> Result<()> {
    if table.first() != Some(&0) || table.last() != Some(&0) {
        bail!("{name}: {what} must begin and end with a NUL byte");
    }
    Ok(())
}

pub fn is_bitcode(data: &[u8]) -> bool {
    data.starts_with(b"BC\xc0\xde") || data.starts_with(&[0xde, 0xc0, 0x17, 0x0b])
}

/// GCC's slim-LTO proxy ELF symbol table contains only `__gnu_lto_slim`.
/// The real linker-visible symbols live in `.gnu.lto_.symtab.*`, encoded as
/// two NUL-terminated strings (name and COMDAT key) followed by kind,
/// visibility, size, and slot fields. Decode the subset archive extraction
/// needs. Returning `None` is deliberate: an unfamiliar future encoding must
/// make early LTO extraction fail closed rather than discard a live member.
fn scan_gcc_lto_symbols<'link>(
    storage: &'link LinkStorage,
    name_hash_keys: &NameHashKeys,
    data: &'link [u8],
) -> Option<(&'link [LazySym<'link>], &'link [GsymMeta])> {
    const RECORD_TAIL: usize = 1 + 1 + 8 + 4;
    const DEF: u8 = 0;
    const WEAK_DEF: u8 = 1;
    const UNDEF: u8 = 2;
    const WEAK_UNDEF: u8 = 3;
    const COMMON: u8 = 4;

    let next = |pos: &mut usize| -> Option<(&'link [u8], u8)> {
        let rest = data.get(*pos..)?;
        let name_len = rest.iter().position(|&byte| byte == 0)?;
        let name = &rest[..name_len];
        *pos = pos.checked_add(name_len + 1)?;
        let rest = data.get(*pos..)?;
        let comdat_len = rest.iter().position(|&byte| byte == 0)?;
        *pos = pos.checked_add(comdat_len + 1)?;
        let tail = data.get(*pos..pos.checked_add(RECORD_TAIL)?)?;
        let kind = tail[0];
        if kind > COMMON {
            return None;
        }
        *pos += RECORD_TAIL;
        Some((name, kind))
    };

    // Validate and count first so the metadata can use the same arena-backed,
    // exactly-sized representation as ordinary object summaries.
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < data.len() {
        next(&mut pos)?;
        count += 1;
    }
    let meta = arena_slice_zeroed::<GsymMeta>(storage, count);
    let syms = arena_slice_uninit::<LazySym<'link>>(storage, count);
    pos = 0;
    for (row, slot) in meta.iter_mut().zip(syms.iter_mut()) {
        let (name, kind) = next(&mut pos)?;
        let h = name_bytes_hash(name);
        let c = name_confirm(name_hash_keys, name);
        *row = GsymMeta {
            len: name.len() as u32,
            _pad: 0,
            h,
            c,
        };
        slot.write(match kind {
            DEF => LazySym::StrongDef(name),
            WEAK_DEF => LazySym::Def(name),
            UNDEF => LazySym::StrongUndef(name),
            WEAK_UNDEF => LazySym::WeakUndef(name),
            COMMON => LazySym::Common(name),
            _ => unreachable!(),
        });
    }
    // SAFETY: the validation pass counted exactly `count` records, and the
    // second pass initialized one slot for every metadata row.
    let syms = unsafe { assume_init_prefix(syms, syms.len()) };
    Some((syms, meta))
}

/// Unaligned symbol summary scan of a relocatable object. Only reads the
/// fields the extraction fixpoint needs; full validation happens later in
/// ObjectFile::parse for members that actually join the link.
pub fn scan_lazy_symbols<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<Vec<LazySym<'link>>> {
    Ok(scan_member_retained(storage, name, data)?.symbols.to_vec())
}

/// Archive-member facts discovered in one section-header walk.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MemberScan<'link> {
    pub symbols: &'link [LazySym<'link>],
    pub metadata: &'link [GsymMeta],
    pub is_lto: bool,
    pub summary_known: bool,
}

const _: [();
    std::mem::size_of::<(&'static [LazySym<'static>], &'static [GsymMeta], bool, bool)>()] =
    [(); std::mem::size_of::<MemberScan<'static>>()];

/// Archive-member probe whose immutable summary already has the process
/// lifetime required by `MemberUnit` and `LtoUnit`. ELF LTO members retain
/// GCC's real IR summary so archive reachability can be decided before the
/// plugin compiles them. Raw LLVM bitcode and unknown future LTO encodings
/// leave `summary_known` false so the caller can fail closed.
pub fn scan_member_retained<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<MemberScan<'link>> {
    scan_member_impl(storage, name, data, true)
}

/// Scan the proxy ELF symbols of a fat LTO object that the plugin declined,
/// rather than its IR symbols. These rows must remain parallel to the ELF
/// symbol table because full parsing can reuse them.
pub fn scan_elf_member<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<MemberScan<'link>> {
    scan_member_impl(storage, name, data, false)
}

#[inline(always)]
fn checked_elf64_view<'a>(name: &str, data: &'a [u8]) -> Result<Elf64View<'a>> {
    // Every typed parser ID is backed by u32. Once the whole object fits
    // below u32::MAX ELF64 symbols, the parser's section, symbol, and
    // relocation table ranges also fit their IDs. Keep this single up-front
    // comparison out of the per-section and per-symbol loops.
    const MAX_ID_BACKED_OBJECT_SIZE: u64 = u32::MAX as u64 * std::mem::size_of::<Sym>() as u64;
    if data.len() as u64 > MAX_ID_BACKED_OBJECT_SIZE {
        bail!(
            "{name}: ELF object exceeds the supported {}-byte size limit",
            MAX_ID_BACKED_OBJECT_SIZE
        );
    }
    match Elf64View::parse(data) {
        Ok(view) => Ok(view),
        Err(bald_elf64_view::Error::UnsupportedClass(class)) => Err(bald_error::unsupported(
            format!("{name}: unsupported ELF class {class}"),
        )),
        Err(bald_elf64_view::Error::UnsupportedEncoding(_)) => {
            bail!("{name}: only little-endian ELF is supported")
        }
        Err(error) => Err(anyhow::anyhow!("{name}: {error}")),
    }
}

fn scan_member_impl<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    prefer_lto_symbols: bool,
) -> Result<MemberScan<'link>> {
    let name_hash_keys = storage.name_hash().keys();
    // The summary reads the same tables the parser does, so a 32-bit member
    // is widened here too — and the widened bytes are what a later full
    // parse of the same member sees, since it goes through the same door.
    let data = if elf32::is_elf32(data) {
        elf32::widen(storage, name, data)?
    } else {
        data
    };
    if is_bitcode(data) {
        return Ok(MemberScan {
            symbols: &[],
            metadata: &[],
            is_lto: true,
            summary_known: false,
        });
    }
    let view = checked_elf64_view(name, data)?;
    let shnum = view.section_count();
    let shstr = view.section_name_table();
    // Preserve the fixed-array shape in the two hot walks below. The shared
    // view owns table validation and index arithmetic; direct endian reads
    // from a `&[u8; 64]` still compile to the same unaligned loads as the
    // former local parser.
    let sh_bytes = view.section_table_bytes();
    let shdr = |i: usize| -> &[u8; 64] { sh_bytes[i * 64..i * 64 + 64].try_into().unwrap() };

    // One walk over the headers: spot `.gnu.lto_*` sections (LTO input) and
    // find the symbol table. The summary is still collected for an LTO
    // object — a fat LTO member the plugin declines joins the extraction
    // fixpoint like any other member.
    let mut lto = false;
    let mut lto_symtab = None;
    let mut symtab_shndx = None;
    for i in 0..shnum {
        let sh = shdr(i);
        let name_off = bald_binary_read::read_u32_le(sh, 0).unwrap() as usize;
        if name_off >= shstr.len() {
            bail!(
                "{name}: section {i} name offset {name_off} is outside the section-name string table"
            );
        }
        let rest = &shstr[name_off..];
        if !lto && rest.starts_with(b".gnu.lto_") {
            lto = true;
        }
        if prefer_lto_symbols
            && lto_symtab.is_none()
            && (rest.starts_with(b".gnu.lto_.symtab\0") || rest.starts_with(b".gnu.lto_.symtab."))
        {
            let off = bald_binary_read::read_u64_le(sh, 24).unwrap() as usize;
            let size = bald_binary_read::read_u64_le(sh, 32).unwrap() as usize;
            lto_symtab = bald_binary_read::slice(data, off, size);
        }
        if symtab_shndx.is_none() && bald_binary_read::read_u32_le(sh, 4) == Some(SHT_SYMTAB) {
            symtab_shndx = Some(i);
        }
    }

    if lto
        && prefer_lto_symbols
        && let Some(lto_data) = lto_symtab
        && let Some(summary) = scan_gcc_lto_symbols(storage, name_hash_keys, lto_data)
    {
        return Ok(MemberScan {
            symbols: summary.0,
            metadata: summary.1,
            is_lto: true,
            summary_known: true,
        });
    }

    let mut syms: &'link [LazySym<'link>] = &[];
    let mut meta: &'link [GsymMeta] = &[];
    if let Some(i) = symtab_shndx {
        let sh = shdr(i);
        let sym_off = usize::try_from(bald_binary_read::read_u64_le(sh, 24).unwrap())
            .with_context(|| format!("{name}: symbol table offset is too large"))?;
        let sym_size = usize::try_from(bald_binary_read::read_u64_le(sh, 32).unwrap())
            .with_context(|| format!("{name}: symbol table size is too large"))?;
        let sym_entsize = bald_binary_read::read_u64_le(sh, 56).unwrap();
        if sym_entsize != std::mem::size_of::<Sym>() as u64 {
            bail!(
                "{name}: invalid symbol table entry size {sym_entsize} (expected {})",
                std::mem::size_of::<Sym>()
            );
        }
        if !sym_size.is_multiple_of(std::mem::size_of::<Sym>()) {
            bail!("{name}: symbol table is not a whole number of entries");
        }
        let sym_count = sym_size / std::mem::size_of::<Sym>();
        let first_global = bald_binary_read::read_u32_le(sh, 44).unwrap() as usize;
        if first_global > sym_count {
            bail!("{name}: symbol table first-global index out of range");
        }
        // The whole symbol table must fit in the member, or a malformed
        // sh_size would drive `reserve` (below) into a multi-terabyte
        // allocation that aborts the process instead of erroring.
        let Some(sym_end) = bald_binary_read::array_end(data, sym_off, sym_count, 24) else {
            bail!("{name}: symbol table out of bounds");
        };
        let strtab_idx = bald_binary_read::read_u32_le(sh, 40).unwrap() as usize;
        if strtab_idx >= shnum {
            bail!("{name}: symbol table string-table index out of range");
        }
        let ssh = shdr(strtab_idx);
        if bald_binary_read::read_u32_le(ssh, 4) != Some(SHT_STRTAB) {
            bail!("{name}: symbol string table is not SHT_STRTAB");
        }
        let str_off = bald_binary_read::read_u64_le(ssh, 24).unwrap() as usize;
        let str_size = bald_binary_read::read_u64_le(ssh, 32).unwrap() as usize;
        let strtab = bald_binary_read::slice(data, str_off, str_size)
            .with_context(|| format!("{name}: bad strtab"))?;
        validate_elf_string_table(name, strtab, "symbol string table")?;

        // The symbol table is now known to lie within `data`, so slice it once
        // and read fields out of fixed-size arrays. `chunks_exact(24)` yields
        // exactly-24-byte slices; the `&[u8; 24]` cast turns every field access
        // below into a compile-time-checked array index, eliding the per-field
        // slice bounds checks the byte-at-offset reads incurred. This loop runs
        // over the globals of every archive member, so the saving compounds.
        let symtab = &data[sym_off..sym_end];
        let nglobals = sym_count - first_global;
        let sym_slots = arena_slice_uninit::<LazySym<'link>>(storage, nglobals);
        let globals = arena_slice_zeroed::<GsymMeta>(storage, nglobals);
        for (gi, e) in symtab.chunks_exact(24).skip(first_global).enumerate() {
            let e: &[u8; 24] = e.try_into().unwrap();
            let st_name = bald_binary_read::read_u32_le(e, 0).unwrap();
            if st_name as usize >= strtab.len() {
                bail!(
                    "{name}: global symbol {} name offset {st_name} is outside its string table",
                    first_global + gi
                );
            }
            let st_info = e[4];
            let st_shndx = bald_binary_read::read_u16_le(e, 6).unwrap();
            // Find the NUL and build both hashes in the summary's first walk.
            // Resolution and any later full parse consume these exact bits.
            let (nm, h, c) = c_str_hash2(name_hash_keys, strtab, st_name);
            globals[gi] = GsymMeta {
                len: nm.len() as u32,
                _pad: 0,
                h,
                c,
            };
            let binding = st_info >> 4;
            let summary = if st_shndx == SHN_UNDEF {
                if binding == STB_WEAK {
                    LazySym::WeakUndef(nm)
                } else {
                    LazySym::StrongUndef(nm)
                }
            } else if st_shndx == SHN_COMMON {
                LazySym::Common(nm)
            } else if binding == STB_WEAK {
                LazySym::Def(nm)
            } else {
                LazySym::StrongDef(nm)
            };
            sym_slots[gi].write(summary);
        }
        // SAFETY: `chunks_exact(24)` has `sym_count` entries, skipping the
        // validated `first_global` leaves exactly `nglobals`, and the loop
        // initialized the correspondingly indexed slot on every iteration.
        syms = unsafe { assume_init_prefix(sym_slots, sym_slots.len()) };
        meta = globals;
    }
    Ok(MemberScan {
        symbols: syms,
        metadata: meta,
        is_lto: lto,
        summary_known: !lto || !prefer_lto_symbols,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error_message(data: &'static [u8]) -> String {
        let storage = LinkStorage::new();
        match scan_member_retained(&storage, "bad.o", data) {
            Ok(_) => panic!("malformed object was accepted"),
            Err(error) => error.to_string(),
        }
    }

    fn elf_with_symtab(first_global: u32, sym_size: u64, sym_entsize: u64) -> &'static [u8] {
        const SHOFF: usize = 64;
        const SHNUM: usize = 3;
        const SYMOFF: usize = SHOFF + SHNUM * 64;
        let mut data = vec![0; SYMOFF + sym_size as usize + 1];
        data[..6].copy_from_slice(b"\x7fELF\x02\x01");
        data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
        data[0x3a..0x3c].copy_from_slice(&(64u16).to_le_bytes());
        data[0x3c..0x3e].copy_from_slice(&(SHNUM as u16).to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&(2u16).to_le_bytes());

        let sym = SHOFF + 64;
        data[sym + 4..sym + 8].copy_from_slice(&SHT_SYMTAB.to_le_bytes());
        data[sym + 24..sym + 32].copy_from_slice(&(SYMOFF as u64).to_le_bytes());
        data[sym + 32..sym + 40].copy_from_slice(&sym_size.to_le_bytes());
        data[sym + 40..sym + 44].copy_from_slice(&(2u32).to_le_bytes());
        data[sym + 44..sym + 48].copy_from_slice(&first_global.to_le_bytes());
        data[sym + 56..sym + 64].copy_from_slice(&sym_entsize.to_le_bytes());

        let strtab = SHOFF + 128;
        data[strtab + 4..strtab + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        data[strtab + 24..strtab + 32]
            .copy_from_slice(&((SYMOFF + sym_size as usize) as u64).to_le_bytes());
        data[strtab + 32..strtab + 40].copy_from_slice(&(1u64).to_le_bytes());
        Box::leak(data.into_boxed_slice())
    }

    fn elf_with_extended_shstrndx() -> &'static [u8] {
        const SHOFF: usize = 64;
        const SHNUM: usize = 3;
        const STROFF: usize = SHOFF + SHNUM * 64;
        const NAMES: &[u8] = b"\0.gnu.lto_.opts\0";
        let mut data = vec![0; STROFF + NAMES.len()];
        data[..6].copy_from_slice(b"\x7fELF\x02\x01");
        data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
        data[0x3a..0x3c].copy_from_slice(&(64u16).to_le_bytes());
        data[0x3c..0x3e].copy_from_slice(&(SHNUM as u16).to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&SHN_XINDEX.to_le_bytes());

        // Extended e_shstrndx stores the real index in section zero's sh_link.
        data[SHOFF + 40..SHOFF + 44].copy_from_slice(&(2u32).to_le_bytes());
        let lto = SHOFF + 64;
        data[lto..lto + 4].copy_from_slice(&(1u32).to_le_bytes());
        data[lto + 4..lto + 8].copy_from_slice(&SHT_PROGBITS.to_le_bytes());
        let strtab = SHOFF + 128;
        data[strtab + 4..strtab + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        data[strtab + 24..strtab + 32].copy_from_slice(&(STROFF as u64).to_le_bytes());
        data[strtab + 32..strtab + 40].copy_from_slice(&(NAMES.len() as u64).to_le_bytes());
        data[STROFF..].copy_from_slice(NAMES);
        Box::leak(data.into_boxed_slice())
    }

    #[test]
    fn accepts_well_formed_empty_global_symbol_table() {
        let storage = LinkStorage::new();
        let data = elf_with_symtab(1, 24, 24);
        let scan = scan_member_retained(&storage, "valid.o", data).unwrap();
        assert!(scan.symbols.is_empty());
    }

    #[test]
    fn rejects_first_global_past_symbol_table() {
        let data = elf_with_symtab(2, 24, 24);
        assert!(error_message(data).contains("first-global index out of range"));
    }

    #[test]
    fn rejects_partial_symbol_entry() {
        let data = elf_with_symtab(1, 25, 24);
        assert!(error_message(data).contains("whole number of entries"));
    }

    #[test]
    fn rejects_wrong_symbol_entry_size() {
        let data = elf_with_symtab(1, 24, 16);
        assert!(error_message(data).contains("invalid symbol table entry size"));
    }

    #[test]
    fn rejects_section_name_offset_outside_string_table() {
        let mut data = elf_with_symtab(1, 24, 24).to_vec();
        let section = 64 + 64;
        data[section..section + 4].copy_from_slice(&1u32.to_le_bytes());
        let data = Box::leak(data.into_boxed_slice());
        assert!(error_message(data).contains("section 1 name offset 1"));
    }

    #[test]
    fn rejects_global_symbol_name_offset_outside_string_table() {
        let mut data = elf_with_symtab(0, 24, 24).to_vec();
        let symbol = 64 + 3 * 64;
        data[symbol..symbol + 4].copy_from_slice(&1u32.to_le_bytes());
        let data = Box::leak(data.into_boxed_slice());
        assert!(error_message(data).contains("global symbol 0 name offset 1"));
    }

    #[test]
    fn rejects_unterminated_elf_string_table() {
        let mut data = elf_with_symtab(1, 24, 24).to_vec();
        *data.last_mut().unwrap() = b'x';
        let data = Box::leak(data.into_boxed_slice());
        assert!(error_message(data).contains("must begin and end with a NUL byte"));
    }

    #[test]
    fn follows_extended_section_name_index_for_lto_detection() {
        let storage = LinkStorage::new();
        let data = elf_with_extended_shstrndx();
        let scan = scan_member_retained(&storage, "extended.o", data).unwrap();
        assert!(scan.is_lto);
    }
}

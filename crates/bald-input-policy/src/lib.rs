pub mod versions;
pub mod warnings;
use anyhow::{Result, bail};
use bald_elf_abi::Sym;
use bald_elf_types::{SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX};
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, OnceLock};

#[derive(Default)]
pub struct ParsePolicy {
    /// Each archive's symbol-table names, NUL-terminated, as the address and
    /// length of their copy in the link storage's arena, then the address and
    /// count of the non-empty names' `(offset, length)` spans in that copy;
    /// or, for a GNU index not yet read, its bytes' address and length, its
    /// width, `usize::MAX - 1`, and the reader to run on first use.
    pub archive_symbols: OnceLock<Mutex<std::collections::HashMap<String, [usize; 5]>>>,
    pub gc_names: AtomicBool,
    pub dependent_libraries: AtomicBool,
    /// Some input defines a global `STT_GNU_IFUNC` symbol.
    pub ifunc_definitions: AtomicBool,
    pub lld: AtomicBool,
    pub relocatable_lto: AtomicBool,
    pub relocatable_output: AtomicBool,
    pub native_names: OnceLock<Mutex<Vec<bald_input_origin::native::Registration>>>,
    /// The link's name classifier (its version script's), applied to each
    /// defined global while parse has its name in cache.
    pub name_classes: OnceLock<NameClassifier>,
    /// An implicit VERSION block changed the classifier after input parsing.
    pub stale_name_classes: AtomicBool,
    /// The link's section placement classifier, applied to each named
    /// section while parse has its header and name in cache, with the
    /// keep-text-prefix setting it was built for.
    pub section_hints: OnceLock<(bool, SectionHinter)>,
    /// The archive-name table keys extraction resolved for each lazy
    /// member's global rows (see `bald_resolve_name_keys`).
    pub name_keys: Mutex<NameKeys>,
}

/// Archive-name table keys by member: each member's global metadata
/// address maps to the address and length of its rows' key words (the
/// table's packed entry handles, zero for none) in link storage, all from
/// one table whose keys stay below `key_bound`.
#[derive(Default)]
pub struct NameKeys {
    /// The address of the archive-name table itself, retained in link
    /// storage, or zero: resolution probes it for names no row key covers.
    pub table: usize,
    pub key_bound: usize,
    pub members: std::collections::HashMap<usize, (usize, usize)>,
}

/// A section's placement hint from its header, name, machine and file name
/// and the link's keep-text-prefix setting (see `bald_section_hints`); zero
/// asks the full classification. The setting is stored separately from this
/// stateless function, so registering it needs no allocation.
pub type SectionHinter = fn(&bald_elf_abi::Shdr, &[u8], u16, &str, bool) -> u32;

/// A name's version-script class as a nonzero code (see `bald_version_script`).
pub type NameClassifier = Box<dyn Fn(&[u8]) -> u32 + Send + Sync>;

/// OS- and processor-specific symbol bindings remain valid extensions.
#[inline]
pub fn symbol(name: &str, symbol: &Sym) -> Result<()> {
    if (3..10).contains(&symbol.binding()) {
        bail!("{name}: symbol has invalid binding {}", symbol.binding());
    }
    if symbol.st_shndx == bald_elf_types::SHN_COMMON
        && (!symbol.st_value.is_power_of_two() || symbol.st_value > u64::from(u32::MAX))
    {
        let alignment = symbol.st_value;
        bail!("{name}: common symbol has invalid alignment {alignment}");
    }
    Ok(())
}

pub fn missing_symtab(name: &str, sections: &[bald_elf_abi::Shdr]) -> Result<()> {
    if sections.iter().any(|s| s.sh_type == bald_elf_types::SHT_GNU_VERSYM) {
        bail!("{name}: version symbol section has no symbol table");
    }
    Ok(())
}

/// Whether `symbol` is defined in an allocated SHF_MERGE section under a
/// name the output keeps: neither an empty nor a `.L` local.
#[inline]
pub fn names_merge_bytes(sections: &[bald_elf_abi::Shdr], symbol: &Sym, ext: Option<&u32>, strtab: &[u8]) -> bool {
    let st_shndx = symbol.st_shndx;
    let shndx = match st_shndx {
        SHN_XINDEX => ext.map_or(usize::MAX, |&index| index as usize),
        SHN_UNDEF => return false,
        index if index >= SHN_LORESERVE => return false,
        index => index as usize,
    };
    let merge = bald_elf_types::SHF_MERGE | bald_elf_types::SHF_ALLOC;
    if sections.get(shndx).is_none_or(|section| section.sh_flags & merge != merge) {
        return false;
    }
    let name = &strtab[symbol.st_name as usize..];
    let local = symbol.binding() == bald_elf_types::STB_LOCAL;
    !(local && (name.first().is_none_or(|&byte| byte == 0) || name.starts_with(b".L")))
}

/// Linker-only intermediate representation never contributes final payload bytes.
#[inline]
pub fn is_linker_ir_section(name: &[u8]) -> bool {
    name.starts_with(b".gnu.lto_") || name == b".llvmbc" || name == b".llvmcmd"
}

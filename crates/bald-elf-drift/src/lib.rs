//! Semantic section-drift facts compose across regular archive members.
use bald_elf_types::{
    SHF_ALLOC, SHF_EXECINSTR, SHF_MERGE, SHF_TLS, SHF_WRITE, SHT_CREL, SHT_DYNSYM, SHT_PROGBITS,
    SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_elf64_view::Elf64View;
use bald_input_types::SectionId;
const NON_ALLOC: u8 = 1;
const DEBUG: u8 = 2;
const GDB: u8 = 4;
const ICF: u8 = 8;
const GDB_SOURCES: [&[u8]; 8] = [
    b"info",
    b"abbrev",
    b"ranges",
    b"rnglists",
    b"addr",
    b"types",
    b"gnu_pubnames",
    b"gnu_pubtypes",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Facts(u8);
impl Facts {
    pub const fn unknown() -> Self {
        Self(15)
    }
    /// Classify while the individual member's section ids still have meaning.
    /// This is transient plan metadata; ordinary cache generations need no
    /// additional records, allocations, input reads or serialization.
    pub fn classify(data: &[u8], sections: &[SectionId]) -> Self {
        if sections.is_empty() {
            return Self::default();
        }
        let Ok(view) = Elf64View::parse(data) else {
            return Self(15);
        };
        let mut facts = Self::default();
        for section in sections {
            let Some(header) = view.section(section.index()) else {
                return Self(15);
            };
            let Some(name) = view.section_name(header) else {
                return Self(15);
            };
            let debug = name
                .strip_prefix(b".debug_")
                .or_else(|| name.strip_prefix(b".zdebug_"));
            if let Some(base) = debug {
                facts.0 |= DEBUG;
                if GDB_SOURCES.contains(&base) {
                    facts.0 |= GDB;
                }
            }
            // Generated symbol/string/relocation tables are not assembled by
            // output-section compression. Their field repairs are separately
            // proved by the generic patch planner.
            if header.flags() & SHF_ALLOC == 0
                && !matches!(
                    header.section_type(),
                    SHT_SYMTAB
                        | SHT_DYNSYM
                        | SHT_STRTAB
                        | SHT_RELA
                        | SHT_REL
                        | SHT_CREL
                        | SHT_SYMTAB_SHNDX
                )
            {
                facts.0 |= NON_ALLOC;
            }
            if !(name == b".data" || name.starts_with(b".data."))
                || name.starts_with(b".data.rel.ro")
                || header.section_type() != SHT_PROGBITS
                || header.flags() & (SHF_ALLOC | SHF_WRITE) != SHF_ALLOC | SHF_WRITE
                || header.flags() & (SHF_EXECINSTR | SHF_MERGE | SHF_TLS) != 0
            {
                facts.0 |= ICF;
            }
        }
        facts
    }
    pub fn merge(&mut self, other: Self) {
        self.0 |= other.0;
    }
    pub fn non_alloc_content(self) -> bool {
        self.0 & NON_ALLOC != 0
    }
    pub fn debug(self) -> bool {
        self.0 & DEBUG != 0
    }
    pub fn gdb_index(self) -> bool {
        self.0 & GDB != 0
    }
    pub fn icf_data_only(self) -> bool {
        self.0 & ICF == 0
    }
}

/// An archive member's ids refer to its own normalized ELF view, not to the
/// enclosing archive or to another member's section table.
#[derive(Debug)]
pub struct Member {
    pub data: std::ops::Range<usize>,
    pub path: String,
    pub sections: Vec<SectionId>,
}
pub fn matches(
    data: &[u8],
    sections: &[SectionId],
    predicate: impl Fn(&[u8], u64) -> bool,
) -> bool {
    if sections.is_empty() {
        return false;
    }
    let Ok(view) = Elf64View::parse(data) else {
        return true;
    };
    sections.iter().any(|section| {
        view.section(section.index()).is_none_or(|header| {
            view.section_name(header)
                .is_none_or(|name| predicate(name, header.flags()))
        })
    })
}

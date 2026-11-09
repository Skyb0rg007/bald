//! DSO dynamic symbols and dependencies; contents remain in the shared object.
mod security;
mod warnings;
use anyhow::{Context, Result};
use bald_aarch64_encoding::GNU_PROPERTY_AARCH64_FEATURE_1_AND;
use bald_elf_abi::{Dyn, Ehdr, Shdr, Sym, Verdaux, Verdef, Vernaux, Verneed, valid_section_header_entsize};
use bald_elf_types::{
    Arch, DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_SONAME, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EM_AARCH64, ET_DYN,
    SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_NOBITS, SHT_NOTE, SHT_STRTAB,
    STB_LOCAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_TLS, VER_NDX_GLOBAL, VERSYM_HIDDEN,
    parse_gnu_properties,
};
use bald_error::implementation::{integer_context_message, message as msg, missing, missing_message};
use bald_input_storage::LinkStorage;
use rustc_hash::FxHashMap;
type ProtectedAliases = FxHashMap<(u16, u64), (u64, u32, bool)>;
#[derive(Clone, Copy)]
pub struct DsoSym<'link> {
    pub other: u8,
    pub weak: bool,
    /// STV_PROTECTED: the library binds it locally, so a copy in an executable would split it in two.
    pub protected: bool,
    pub readonly: bool,
    pub sym_type: u8,
    pub first_version: bool,
    /// The defining section's index, for the alignment a copy keeps (see [`SharedObject::copy_alignment`]). Fits in the padding.
    shndx: u16,
    pub size: u64,
    /// Address within the DSO — used to find aliases for COPY relocations.
    pub value: u64,
    /// Exact runtime version name, or None for an unversioned symbol.
    pub version: Option<&'link [u8]>,
}
const _: [(); std::mem::size_of::<(u64, u64, u64, Option<&[u8]>)>()] = [(); std::mem::size_of::<DsoSym<'_>>()];
#[cold]
fn unsupported_machine(name: &str, machine: u16) -> anyhow::Error {
    bald_error::unsupported(format!(
        "{name}: shared object has unsupported machine {machine} (bald links {})",
        bald_elf_types::Arch::SUPPORTED_MACHINES
    ))
}
impl DsoSym<'_> {
    #[inline]
    pub fn variant_cc(self) -> bool {
        self.other & 0x80 != 0
    }
    /// An absolute exported version-node marker has no allocated DSO section.
    pub fn is_absolute(self) -> bool {
        self.shndx == bald_elf_types::SHN_ABS
    }
    pub fn is_common(self) -> bool {
        self.shndx == bald_elf_types::SHN_COMMON
    }
    /// COPY aliases must designate the same storage, not merely equal values.
    pub fn same_location(self, other: Self) -> bool {
        self.shndx == other.shndx && self.value == other.value
    }
    /// Consumers import IFUNCs as FUNC; the loader reads provider semantics.
    #[inline]
    pub fn import_type(self) -> u8 {
        if self.sym_type == STT_GNU_IFUNC { STT_FUNC } else { self.sym_type }
    }
}
/// A version an undefined reference asks for, and the library its `.gnu.version_r` entry names (`vn_file`).
#[derive(Clone, Copy)]
pub struct NeededVersion<'link> {
    pub name: &'link [u8],
    pub file: &'link [u8],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DsoRefKind {
    Strong,
    Weak,
    Needed,
}
#[derive(Clone, Copy)]
pub struct DsoRef<'link> {
    pub variant_cc: bool,
    /// Requested identity: `base@version` for versioned symbol references.
    pub name: &'link [u8],
    pub kind: DsoRefKind,
    /// ELF type from an undefined dynsym entry. DT_NEEDED records share this
    /// compact representation and use STT_NOTYPE.
    pub sym_type: u8,
    /// The reference asks for a version (`foo@GLIBC_2.2.5`), which only a
    /// library's versioned definition can answer. Fits in the padding.
    pub versioned: bool,
    pub symbol_index: u32,
}
const _: [(); 24] = [(); std::mem::size_of::<DsoRef<'static>>()];
#[derive(Clone)]
pub struct SharedObject<'link> {
    dynsym_base: usize,
    /// Input scan rank; equal ranks belong to one archive group. Zero when unknown.
    pub rank: u32,
    /// Reconsider as-needed definitions when this archive group is rescanned.
    pub grouped: bool,
    pub has_variant_cc: bool,
    pub has_tls_definitions: bool,
    pub has_ifunc_definitions: bool,
    /// No definition can carry a version without a parsed version-definition table.
    pub has_version_definitions: bool,
    pub name: String,
    pub soname: Vec<u8>,
    pub defs: FxHashMap<&'link [u8], &'link DsoSym<'link>>,
    /// Strong undefined dynsym names, with any requested version and provider.
    pub strong_undefs: Vec<(&'link [u8], Option<NeededVersion<'link>>)>,
    /// Undefined names resolved by the GNU DT_NEEDED closure during extraction.
    pub extraction_resolved: rustc_hash::FxHashSet<&'link [u8]>,
    /// DT_NEEDED entries; runpath below uses DT_RUNPATH, else DT_RPATH.
    pub needed: Vec<&'link [u8]>,
    pub audit: Vec<&'link [u8]>,
    pub runpath: Vec<&'link [u8]>,
    /// Dynamic references: strong/weak undefined symbols and DT_NEEDED
    /// library names, including symbol types for positional DSO resolution.
    pub refs: Vec<DsoRef<'link>>,
    /// Loaded under --as-needed: only record DT_NEEDED if actually used.
    pub as_needed: bool,
    /// Loaded through DT_NEEDED: bind weak regular references without a direct dependency.
    pub indirect: bool,
    /// Archive member, with its -static mode; None for an ordinary DSO input.
    pub archive_mode: Option<bool>,
    /// Dependencies join the link under `--copy-dt-needed-entries`.
    pub copy_needed: bool,
    /// Loaded as an explicit --copy-dt-needed-entries dependency.
    pub copied_dependency: bool,
    /// Defines GLIBC_ABI_DT_RELR, required by RELR outputs.
    pub provides_relr_ver: bool,
    /// DF_1_PIE distinguishes an executable from a shared-library input.
    pub is_pie: bool,
    /// ELF machine for target inference and compatibility checks.
    pub e_machine: u16,
    /// Widened from ELFCLASS32: tells a riscv32 DSO from a riscv64 one.
    pub elf32: bool,
    /// Transcoded from big-endian: which byte order of its machine it is.
    pub big_endian: bool,
    /// The section headers, which say how aligned a copied definition is.
    sections: &'link warnings::Sections<'link>,
    /// Processor-specific ELF flags used when a DSO selects the target and to
    /// enforce RISC-V ABI compatibility across every input kind.
    pub e_flags: u32,
    /// GNU_PROPERTY_AARCH64_FEATURE_1_AND for `-z gcs-report-dynamic`, else zero.
    pub aarch64_features: u32,
    protected_storage: std::sync::OnceLock<ProtectedAliases>,
}
impl<'link> SharedObject<'link> {
    /// GNU treats a weak object's strong protected alias as protected storage.
    pub fn protected_storage(&self, symbol: DsoSym<'_>) -> bool {
        if symbol.protected {
            return true;
        }
        if !symbol.weak || symbol.sym_type != bald_elf_types::STT_OBJECT {
            return false;
        }
        let aliases = self.protected_storage.get_or_init(|| {
            let mut aliases: FxHashMap<_, _> = self
                .defs
                .values()
                .filter(|s| !s.weak && s.protected && s.sym_type == bald_elf_types::STT_OBJECT)
                .map(|s| ((s.shndx, s.value), (s.size, self.definition_index(s), s.protected)))
                .collect();
            if aliases.is_empty() {
                return aliases;
            }
            for &strong in self.defs.values().filter(|s| !s.weak && s.sym_type == bald_elf_types::STT_OBJECT) {
                let candidate = (strong.size, self.definition_index(strong), strong.protected);
                if let Some(previous) = aliases.get_mut(&(strong.shndx, strong.value))
                    && (candidate.0, candidate.1) >= (previous.0, previous.1)
                {
                    *previous = candidate;
                }
            }
            aliases
        });
        aliases.get(&(symbol.shndx, symbol.value)).is_some_and(|alias| alias.2)
    }
    /// A copy with `defs` in place of this library's definitions, sparing
    /// the clone of a large table that is about to be filtered.
    pub fn with_defs(&self, defs: FxHashMap<&'link [u8], &'link DsoSym<'link>>) -> Self {
        let Self {
            dynsym_base,
            rank,
            grouped,
            has_variant_cc,
            has_tls_definitions,
            has_ifunc_definitions,
            has_version_definitions,
            name,
            soname,
            strong_undefs,
            extraction_resolved,
            needed,
            audit,
            runpath,
            refs,
            as_needed,
            indirect,
            archive_mode,
            copy_needed,
            copied_dependency,
            provides_relr_ver,
            is_pie,
            e_machine,
            elf32,
            big_endian,
            sections,
            e_flags,
            aarch64_features,
            protected_storage: _,
            defs: _,
        } = self;
        Self {
            dynsym_base: *dynsym_base,
            rank: *rank,
            grouped: *grouped,
            has_variant_cc: *has_variant_cc,
            has_tls_definitions: *has_tls_definitions,
            has_ifunc_definitions: *has_ifunc_definitions,
            has_version_definitions: *has_version_definitions,
            name: name.clone(),
            soname: soname.clone(),
            defs,
            strong_undefs: strong_undefs.clone(),
            extraction_resolved: extraction_resolved.clone(),
            needed: needed.clone(),
            audit: audit.clone(),
            runpath: runpath.clone(),
            refs: refs.clone(),
            as_needed: *as_needed,
            indirect: *indirect,
            archive_mode: *archive_mode,
            copy_needed: *copy_needed,
            copied_dependency: *copied_dependency,
            provides_relr_ver: *provides_relr_ver,
            is_pie: *is_pie,
            e_machine: *e_machine,
            elf32: *elf32,
            big_endian: *big_endian,
            sections: *sections,
            e_flags: *e_flags,
            aarch64_features: *aarch64_features,
            protected_storage: Default::default(),
        }
    }
}
/// DSO definition/reference nominations in library order; GNU's final policy
/// filters incompatible late definitions before exporting regular symbols.
pub fn export_candidate_names<'link>(dsos: &[SharedObject<'link>], needed: &[SharedObject<'link>]) -> Vec<&'link [u8]> {
    (dsos.iter().chain(needed))
        .flat_map(|dso| {
            let refs = (dso.refs.iter())
                .filter(|reference| reference.kind != DsoRefKind::Needed)
                .map(|reference| reference.name);
            dso.defs.keys().copied().chain(refs)
        })
        .collect()
}
impl<'link> SharedObject<'link> {
    /// Resolve @@ requests through the default definition, without extra DSO keys.
    #[inline]
    pub fn definition(&self, name: &[u8]) -> Option<&&'link DsoSym<'link>> {
        self.defs.get(name).or_else(|| self.default_version(name))
    }
    #[cold]
    fn default_version(&self, name: &[u8]) -> Option<&&'link DsoSym<'link>> {
        let at = name.windows(2).position(|bytes| bytes == b"@@")?;
        let symbol = self.defs.get(&name[..at])?;
        (symbol.version == Some(&name[at + 2..])).then_some(symbol)
    }
    pub fn definition_index(&self, symbol: &DsoSym<'_>) -> u32 {
        (((std::ptr::from_ref(symbol) as usize).saturating_sub(self.dynsym_base)) / std::mem::size_of::<DsoSym<'_>>())
            as u32
    }
    /// Original input ABI, retained outside the hot DSO record.
    pub fn osabi(&self) -> u8 {
        self.sections.osabi
    }
    pub fn has_common_definitions(&self) -> bool {
        self.sections.has_common
    }
    pub fn has_section_headers(&self) -> bool {
        !self.sections.headers.is_empty()
    }
    pub fn link_warnings(&self) -> &[(&'link [u8], &'link [u8])] {
        self.sections.warnings
    }
    /// Source provenance survives moves and clones without growing this hot struct.
    pub fn source_identity(&self) -> usize {
        self.sections.headers.as_ptr() as usize
    }
    /// LLD copy alignment: trailing address zeros capped by section alignment.
    pub fn copy_alignment(&self, symbol: &DsoSym<'_>) -> u64 {
        let mut log2 = if symbol.value == 0 { u32::MAX } else { symbol.value.trailing_zeros() };
        if symbol.shndx != 0
            && let Some(section) = self.sections.headers.get(usize::from(symbol.shndx))
        {
            log2 = log2.min(section.sh_addralign.max(1).trailing_zeros());
        }
        if log2 > 31 { 1 } else { 1 << log2 }
    }
    /// Initialized strong non-TLS data displaces COMMON, including typed
    /// zero-sized labels. Nonempty NOBITS data only enlarges its storage.
    pub fn displaces_common(&self, symbol: &DsoSym<'_>) -> bool {
        self.enlarges_common(symbol)
            && !symbol.is_common()
            && (self.sections.headers.get(usize::from(symbol.shndx)))
                .is_none_or(|section| symbol.size == 0 || section.sh_type != SHT_NOBITS)
    }
    /// Only non-TLS strong data definitions enlarge regular COMMON storage.
    pub fn enlarges_common(&self, symbol: &DsoSym<'_>) -> bool {
        !symbol.weak && !matches!(symbol.sym_type, STT_FUNC | STT_GNU_IFUNC | STT_TLS)
    }
}
fn cast_slice<'link, T: bytemuck::Pod>(data: &'link [u8], off: u64, count: usize, what: &str) -> Result<&'link [T]> {
    let start = off as usize;
    let len = count.checked_mul(std::mem::size_of::<T>()).ok_or_else(|| missing("size overflow"))?;
    let end = start.checked_add(len).ok_or_else(|| missing("overflow"))?;
    if end > data.len() {
        return Err(msg(format!("{what} out of bounds")));
    }
    bytemuck::try_cast_slice(&data[start..end]).map_err(|e| msg(format!("{what}: bad cast: {e}")))
}
impl<'link> SharedObject<'link> {
    pub fn parse(
        storage: &'link LinkStorage,
        name: String,
        fallback_soname: &str,
        data: &'link [u8],
        as_needed: bool,
    ) -> Result<Self> {
        Self::parse_with_soname_bytes(storage, name, fallback_soname.as_bytes(), data, as_needed)
    }
    /// Native script paths can name a DSO outside UTF-8; its fallback
    /// DT_NEEDED identity is an ELF byte string too.
    pub fn parse_with_soname_bytes(
        storage: &'link LinkStorage,
        name: String,
        fallback_soname: &[u8],
        data: &'link [u8],
        as_needed: bool,
    ) -> Result<Self> {
        Self::parse_with_policy(storage, name, fallback_soname, data, as_needed, false)
    }
    /// Defined version index zero is GNU's unversioned spelling; LLD rejects it.
    pub fn parse_with_policy(
        storage: &'link LinkStorage,
        name: String,
        fallback_soname: &[u8],
        data: &'link [u8],
        as_needed: bool,
        lld: bool,
    ) -> Result<Self> {
        let ehdr: &Ehdr = &cast_slice(data, 0, 1, "ELF header")?[0];
        if ehdr.e_ident[..4] != ELF_MAGIC {
            return Err(msg(format!("{name}: not an ELF file")));
        }
        if ehdr.e_ident[4] != ELFCLASS64 || ehdr.e_ident[5] != ELFDATA2LSB {
            return Err(msg(format!("{name}: only 64-bit little-endian ELF shared objects are supported")));
        }
        if ehdr.e_type != ET_DYN {
            let e_type = ehdr.e_type;
            return Err(msg(format!("{name}: not a shared object (e_type={e_type})")));
        }
        if Arch::from_machine(ehdr.e_machine).is_none() {
            let machine = ehdr.e_machine;
            return Err(unsupported_machine(&name, machine));
        }
        if !valid_section_header_entsize(ehdr.e_shoff, ehdr.e_shentsize) {
            let size = ehdr.e_shentsize;
            return Err(msg(format!(
                "{name}: invalid ELF64 section header entry size {size} (expected {})",
                std::mem::size_of::<Shdr>()
            )));
        }
        // Extended section counts live in section header zero.
        let shnum = if ehdr.e_shnum == 0 && ehdr.e_shoff != 0 {
            let first: &[Shdr] = cast_slice(data, ehdr.e_shoff, 1, "section header 0")
                .with_context(|| format!("{name}: bad section header 0"))?;
            first[0].sh_size as usize
        } else {
            ehdr.e_shnum as usize
        };
        let sections: &'link [Shdr] = cast_slice(data, ehdr.e_shoff, shnum, "section headers")
            .with_context(|| format!("{name}: bad section headers"))?;
        let phdrs: &[bald_elf_abi::Phdr] = if ehdr.e_phnum == 0 {
            &[]
        } else {
            anyhow::ensure!(
                ehdr.e_phentsize as usize == std::mem::size_of::<bald_elf_abi::Phdr>(),
                "{name}: invalid program header entry size"
            );
            cast_slice(data, ehdr.e_phoff, ehdr.e_phnum as usize, "program headers")?
        };
        security::validate(data, phdrs, ehdr, lld)
            .with_context(|| format!("{name}: invalid AArch64 PAuth property"))?;
        let readonly = |sym: &Sym| {
            sections.get(sym.st_shndx as usize).is_some_and(|s| s.sh_flags & bald_elf_types::SHF_WRITE == 0)
                || phdrs.iter().any(|p| {
                    p.p_type == bald_elf_types::PT_GNU_RELRO
                        && sym.st_value >= p.p_vaddr
                        && sym.st_value - p.p_vaddr < p.p_memsz
                })
        };
        let mut dynsym_base = 0;
        let mut tls_definition = false;
        let mut ifunc_definition = false;
        let mut common_definition = false;
        let mut defs: FxHashMap<&'link [u8], &'link DsoSym<'link>> = FxHashMap::default();
        let mut strong_undefs: Vec<(&'link [u8], Option<NeededVersion<'link>>)> = Vec::new();
        // The versions references ask for, read once one does.
        let mut verneed_names: Option<FxHashMap<u16, NeededVersion<'link>>> = None;
        let mut needed: Vec<&'link [u8]> = Vec::new();
        let mut audit = Vec::new();
        let (mut runpath, mut rpath): (Vec<&'link [u8]>, Vec<&'link [u8]>) = Default::default();
        let mut refs: Vec<DsoRef<'link>> = Vec::new();
        let mut soname: Option<Vec<u8>> = None;
        // Locate the version sections first so dynsym parsing can attach the
        // version name to each definition.
        let verdef_names = parse_verdef(&name, data, sections)?;
        let provides_relr_ver = verdef_names.values().any(|v| *v == b"GLIBC_ABI_DT_RELR");
        let mut is_pie = false;
        let versym = parse_versym(&name, data, sections)?;
        if lld {
            bald_input_policy::versions::check(&name, data, sections)?;
        }
        for shdr in sections {
            match shdr.sh_type {
                SHT_DYNSYM => {
                    let entry_size = std::mem::size_of::<Sym>() as u64;
                    if shdr.sh_entsize != entry_size {
                        let size = shdr.sh_entsize;
                        return Err(msg(format!(
                            "{name}: invalid dynsym entry size {size} (expected {})",
                            std::mem::size_of::<Sym>()
                        )));
                    }
                    if !shdr.sh_size.is_multiple_of(entry_size) {
                        return Err(msg(format!("{name}: dynsym contains a partial entry")));
                    }
                    let count = usize::try_from(shdr.sh_size / entry_size).map_err(|error| {
                        integer_context_message(error, format!("{name}: dynsym has too many entries"))
                    })?;
                    if versym.is_some_and(|versions| versions.len() != count) {
                        return Err(msg(format!("{name}: versym count does not match dynsym")));
                    }
                    // LLD also refuses 0: the null entry is always local.
                    if shdr.sh_info as usize > count || lld && shdr.sh_info == 0 {
                        let first_global = shdr.sh_info;
                        return Err(msg(format!("{name}: invalid dynsym sh_info {first_global} for {count} symbols")));
                    }
                    let syms: &[Sym] = cast_slice(data, shdr.sh_offset, count, "dynsym")
                        .with_context(|| format!("{name}: bad dynsym"))?;
                    let strtab = linked_strtab(data, sections, shdr.sh_link as usize, &name, "dynsym", "dynstr")?;
                    let strtab = validate_elf_string_table(&name, strtab, ".dynstr")?;
                    // Pre-size to the dynsym count (libc etc. export thousands
                    // of symbols) so the maps don't grow-and-rehash repeatedly.
                    // `defs` also holds a "base@version" key per versioned symbol
                    // — nearly all of glibc — so it needs room for ~2x count, or
                    // it rehashes once the versioned keys push it past `count`.
                    defs.reserve(2 * count);
                    // Versioned symbols are indexed under a second "base@version"
                    // key. Rather than leak each key separately (thousands of
                    // tiny allocations for glibc), collect them and pack every
                    // key into one buffer below.
                    let mut versioned: Vec<(&'link [u8], &'link [u8], &'link DsoSym<'link>)> = Vec::new();
                    let entries = storage.with_arena(|arena| arena.slice_uninit::<DsoSym<'link>>(count));
                    dynsym_base = entries.as_ptr() as usize;
                    for (i, (sym, entry_slot)) in syms.iter().zip(entries).enumerate().skip(1) {
                        // SPARC application-register reservations are ABI metadata,
                        // even though their symbols have SHN_UNDEF.
                        if ehdr.e_machine == bald_elf_types::EM_SPARCV9 && sym.sym_type() == 13 {
                            continue;
                        }
                        // GNU ld and LLD read a library's symbols from sh_info on.
                        if i < shdr.sh_info as usize {
                            continue;
                        }
                        if sym.binding() == STB_LOCAL {
                            if lld && i >= shdr.sh_info as usize {
                                return Err(msg(format!(
                                    "{name}: local symbol {i} found in the global part of .dynsym"
                                )));
                            }
                            continue;
                        }
                        if matches!(sym.st_other & 3, 1 | 2) {
                            continue;
                        }
                        let name_offset = sym.st_name;
                        let nm = c_str(strtab, name_offset as u64).ok_or_else(|| {
                            missing_message(format!(
                                "{name}: dynsym name offset {name_offset} is outside its string table"
                            ))
                        })?;
                        if nm.is_empty() {
                            continue;
                        }
                        if sym.is_undef() {
                            let index = versym.and_then(|v| v.get(i).copied()).map_or(0, |raw| raw & !VERSYM_HIDDEN);
                            let version = (index > VER_NDX_GLOBAL)
                                .then(|| {
                                    verneed_names
                                        .get_or_insert_with(|| parse_verneed(data, sections))
                                        .get(&index)
                                        .copied()
                                })
                                .flatten();
                            if sym.binding() != STB_WEAK {
                                strong_undefs.push((nm, version));
                            }
                            refs.push(DsoRef {
                                symbol_index: i as u32,
                                variant_cc: sym.st_other & 0x80 != 0,
                                name: version.map_or(nm, |v| storage.retain([nm, b"@", v.name].concat())),
                                kind: if sym.binding() == STB_WEAK { DsoRefKind::Weak } else { DsoRefKind::Strong },
                                sym_type: sym.sym_type(),
                                versioned: versym
                                    .and_then(|versions| versions.get(i).copied())
                                    .is_some_and(|raw| raw & !VERSYM_HIDDEN > VER_NDX_GLOBAL),
                            });
                            continue;
                        }
                        ifunc_definition |= sym.sym_type() == STT_GNU_IFUNC;
                        common_definition |= sym.is_common();
                        tls_definition |= sym.sym_type() == STT_TLS;
                        // versym index: strip the hidden bit; a hidden entry
                        // is a non-default (compat) version, not the default
                        // this name should bind to. Index 0/1 = unversioned.
                        let raw = versym.and_then(|v| v.get(i).copied()).unwrap_or(0);
                        let hidden = raw & VERSYM_HIDDEN != 0;
                        let vndx = raw & !VERSYM_HIDDEN;
                        if lld && vndx == 0 && versym.is_some() {
                            return Err(msg(format!(
                                "{name}: version definition index 0 for symbol {} is out of bounds",
                                String::from_utf8_lossy(nm)
                            )));
                        }
                        let version = if vndx > VER_NDX_GLOBAL {
                            Some(verdef_names.get(&vndx).copied().ok_or_else(|| missing_message(format!(
                                    "{name}: dynsym definition `{}` uses version index {vndx} with no version definition",
                                    String::from_utf8_lossy(nm)
                                )))?)
                        } else {
                            None
                        };
                        let entry: &'link DsoSym<'link> = entry_slot.write(DsoSym {
                            other: sym.st_other,
                            weak: sym.binding() == STB_WEAK,
                            protected: sym.st_other & 3 == 3,
                            readonly: readonly(sym),
                            sym_type: sym.sym_type(),
                            first_version: vndx <= 2,
                            shndx: sym.st_shndx,
                            size: sym.st_size,
                            value: sym.st_value,
                            version,
                        });
                        // A hidden versym is a non-default compatibility
                        // definition (`name@VERSION`). It may satisfy an
                        // explicit versioned reference below, but it cannot
                        // satisfy an ordinary reference to `name`; the runtime
                        // loader deliberately excludes it from base-name
                        // lookup. Index only unversioned/default definitions
                        // under the base name, preferring strong over weak.
                        if !hidden {
                            defs.entry(nm)
                                .and_modify(|cur| {
                                    if cur.weak && !entry.weak {
                                        *cur = entry;
                                    }
                                })
                                .or_insert(entry);
                        }
                        // Defer the explicit versioned name (`base@version`),
                        // which lets a client request a specific version via
                        // `.symver` — including a non-default one the base-name
                        // entry above would hide.
                        if let Some(v) = version {
                            versioned.push((nm, v, entry));
                        }
                    }
                    // Pack explicit-version keys into one buffer, first key winning.
                    let total: usize = versioned.iter().map(|(nm, v, _)| nm.len() + 1 + v.len()).sum();
                    let mut buf: Vec<u8> = Vec::with_capacity(total);
                    for (nm, v, _) in &versioned {
                        buf.extend_from_slice(nm);
                        buf.push(b'@');
                        buf.extend_from_slice(v);
                    }
                    let buf: &'link [u8] = storage.retain(buf);
                    let mut off = 0;
                    for (nm, v, entry) in &versioned {
                        let end = off + nm.len() + 1 + v.len();
                        defs.entry(&buf[off..end]).or_insert(*entry);
                        off = end;
                    }
                }
                SHT_DYNAMIC => {
                    if shdr.sh_entsize != 16 || !shdr.sh_size.is_multiple_of(16) {
                        return Err(msg(format!("{name}: invalid .dynamic entry size or partial entry")));
                    }
                    let count = (shdr.sh_size / 16) as usize;
                    let dyns: &[Dyn] = cast_slice(data, shdr.sh_offset, count, ".dynamic")
                        .with_context(|| format!("{name}: bad .dynamic"))?;
                    let strtab =
                        linked_strtab(data, sections, shdr.sh_link as usize, &name, ".dynamic", ".dynamic strtab")?;
                    let strtab = validate_elf_string_table(&name, strtab, ".dynamic string table")?;
                    for d in dyns {
                        if d.d_tag == bald_elf_types::DT_NULL {
                            break;
                        }
                        match d.d_tag {
                            bald_elf_types::DT_FLAGS_1 => {
                                is_pie |= d.d_val & bald_elf_types::DF_1_PIE != 0;
                            }
                            DT_SONAME => {
                                let string_offset = d.d_val;
                                let value = c_str(strtab, string_offset).ok_or_else(|| {
                                    missing_message(format!(
                                        "{name}: DT_SONAME string offset {string_offset} is outside .dynstr"
                                    ))
                                })?;
                                // GNU ld takes an empty DT_SONAME for none.
                                if lld || !value.is_empty() {
                                    soname = Some(value.to_vec());
                                }
                            }
                            bald_elf_types::DT_AUDIT => {
                                audit.push(c_str(strtab, d.d_val).ok_or_else(|| {
                                    missing_message(format!(
                                        "{name}: DT_AUDIT string offset {} is outside .dynstr",
                                        d.d_val
                                    ))
                                })?);
                            }
                            DT_NEEDED => {
                                let string_offset = d.d_val;
                                let needed_name = c_str(strtab, string_offset).ok_or_else(|| {
                                    missing_message(format!(
                                        "{name}: DT_NEEDED string offset {string_offset} is outside .dynstr"
                                    ))
                                })?;
                                if !needed_name.is_empty() {
                                    needed.push(needed_name);
                                    refs.push(DsoRef {
                                        symbol_index: 0,
                                        variant_cc: false,
                                        name: needed_name,
                                        kind: DsoRefKind::Needed,
                                        sym_type: STT_NOTYPE,
                                        versioned: false,
                                    });
                                }
                            }
                            // Directories to look in. As for the loader, a
                            // DT_RUNPATH makes GNU ld ignore DT_RPATH.
                            DT_RUNPATH | DT_RPATH => {
                                let string_offset = d.d_val;
                                let value = c_str(strtab, string_offset).ok_or_else(|| {
                                    missing_message(format!(
                                        "{name}: dynamic path string offset {string_offset} is outside .dynstr"
                                    ))
                                })?;
                                let list = if d.d_tag == DT_RUNPATH { &mut runpath } else { &mut rpath };
                                list.extend(value.split(|&b| b == b':'));
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        // With no DT_SONAME the input's linker-visible name becomes its
        // dependency identity. Direct files retain their exact path; a -l
        // search retains the requested library filename rather than the
        // filesystem path found through -L.
        let soname = soname.unwrap_or_else(|| fallback_soname.to_vec());
        if runpath.is_empty() {
            runpath = rpath;
        }
        let has_variant_cc = matches!(ehdr.e_machine, bald_elf_types::EM_AARCH64 | bald_elf_types::EM_RISCV)
            && (defs.values().any(|symbol| symbol.variant_cc()) || refs.iter().any(|symbol| symbol.variant_cc));
        Ok(SharedObject {
            indirect: false,
            dynsym_base,
            has_variant_cc,
            has_tls_definitions: tls_definition
                || sections.iter().any(|header| header.sh_flags & bald_elf_types::SHF_TLS != 0),
            has_ifunc_definitions: ifunc_definition,
            has_version_definitions: !verdef_names.is_empty(),
            name,
            soname,
            provides_relr_ver,
            is_pie,
            e_machine: ehdr.e_machine,
            elf32: ehdr.e_ident[bald_elf_types::EI_WIDENED_ELF32] == bald_elf_types::ELFCLASS32,
            big_endian: ehdr.e_ident[bald_elf_types::EI_TRANSCODED_MSB] == bald_elf_types::ELFDATA2MSB,
            e_flags: ehdr.e_flags,
            aarch64_features: aarch64_features(data, sections, ehdr),
            protected_storage: Default::default(),
            sections: warnings::sections(storage, data, sections, ehdr, lld, common_definition)?,
            defs,
            extraction_resolved: Default::default(),
            strong_undefs,
            needed,
            audit,
            runpath,
            refs,
            as_needed,
            archive_mode: None,
            rank: 0,
            grouped: false,
            copy_needed: false,
            copied_dependency: false,
        })
    }
}
/// The GNU_PROPERTY_AARCH64_FEATURE_1_AND bits of an AArch64 library's
/// property notes (any SHT_NOTE section, whatever its name); zero for other
/// machines or a library without them.
fn aarch64_features(data: &[u8], sections: &[Shdr], ehdr: &Ehdr) -> u32 {
    if ehdr.e_machine != EM_AARCH64 {
        return 0;
    }
    let big = ehdr.e_ident[bald_elf_types::EI_TRANSCODED_MSB] == bald_elf_types::ELFDATA2MSB;
    sections
        .iter()
        .filter(|shdr| shdr.sh_type == SHT_NOTE)
        .filter_map(|shdr| {
            let start = usize::try_from(shdr.sh_offset).ok()?;
            let end = start.checked_add(usize::try_from(shdr.sh_size).ok()?)?;
            Some((data.get(start..end)?, shdr.sh_addralign))
        })
        // A corrupt note is not trusted: the library then lacks the bits.
        // AArch64 libraries are LP64 (ELFCLASS64).
        .flat_map(|(note, align)| {
            parse_gnu_properties(note, big, false, align, |kind| kind == GNU_PROPERTY_AARCH64_FEATURE_1_AND)
                .unwrap_or_default()
        })
        .filter(|&(kind, _)| kind == GNU_PROPERTY_AARCH64_FEATURE_1_AND)
        .fold(0, |bits, (_, value)| bits | value)
}
fn parse_versym<'link>(name: &str, data: &'link [u8], sections: &'link [Shdr]) -> Result<Option<&'link [u16]>> {
    let Some(hdr) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERSYM) else {
        return Ok(None);
    };
    if hdr.sh_entsize != std::mem::size_of::<u16>() as u64 {
        let size = hdr.sh_entsize;
        return Err(msg(format!("{name}: invalid versym entry size {size} (expected {})", std::mem::size_of::<u16>())));
    }
    if !hdr.sh_size.is_multiple_of(2) {
        return Err(msg(format!("{name}: versym contains a partial entry")));
    }
    let count = usize::try_from(hdr.sh_size / std::mem::size_of::<u16>() as u64)
        .map_err(|error| integer_context_message(error, format!("{name}: versym has too many entries")))?;
    let entries = cast_slice(data, hdr.sh_offset, count, "versym").with_context(|| format!("{name}: bad versym"))?;
    Ok(Some(entries))
}
/// Parse a DSO's .gnu.version_d into a map from version index to version
/// name. The first Verdaux of each Verdef holds the name; index 1 is the
/// library's own base version (treated as unversioned).
fn parse_verdef<'link>(name: &str, data: &'link [u8], sections: &'link [Shdr]) -> Result<FxHashMap<u16, &'link [u8]>> {
    let mut names = FxHashMap::default();
    let Some(vd_hdr) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERDEF) else {
        return Ok(names);
    };
    let strtab_hdr = sections
        .get(vd_hdr.sh_link as usize)
        .ok_or_else(|| missing_message(format!("{name}: bad verdef strtab link")))?;
    if strtab_hdr.sh_type != SHT_STRTAB {
        return Err(msg(format!("{name}: verdef link is not a string table")));
    }
    let vstart = strtab_hdr.sh_offset as usize;
    let strtab = vstart
        .checked_add(strtab_hdr.sh_size as usize)
        .and_then(|e| data.get(vstart..e))
        .ok_or_else(|| missing_message(format!("{name}: verdef strtab out of range")))?;
    let strtab = validate_elf_string_table(name, strtab, "verdef string table")?;
    let base = vd_hdr.sh_offset as usize;
    let end = base
        .checked_add(vd_hdr.sh_size as usize)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| missing_message(format!("{name}: verdef section out of range")))?;
    if vd_hdr.sh_size != 0 && vd_hdr.sh_size < std::mem::size_of::<Verdef>() as u64 {
        return Err(msg(format!("{name}: truncated version definition")));
    }
    let mut pos = base;
    // Every non-terminal vd_next must reach another complete record inside
    // this section. Otherwise a corrupt graph could silently stop after the
    // definitions parsed before an out-of-section edge.
    while pos + std::mem::size_of::<Verdef>() <= end {
        let vd: &Verdef = &cast_slice(data, pos as u64, 1, "verdef")?[0];
        if vd.vd_version != 1 || vd.vd_cnt == 0 || vd.vd_aux < std::mem::size_of::<Verdef>() as u32 {
            return Err(msg(format!("{name}: invalid version definition header")));
        }
        let aux_off = pos
            .checked_add(vd.vd_aux as usize)
            .ok_or_else(|| missing_message(format!("{name}: verdef vd_aux overflows")))?;
        if aux_off.checked_add(std::mem::size_of::<Verdaux>()).is_none_or(|aux_end| aux_end > end) {
            let offset = vd.vd_aux;
            return Err(msg(format!("{name}: verdef vd_aux offset {offset} leaves its section")));
        }
        let aux: &Verdaux = &cast_slice(data, aux_off as u64, 1, "verdaux")?[0];
        let version_index = vd.vd_ndx;
        let name_offset = aux.vda_name;
        let version_name = c_str(strtab, name_offset as u64).ok_or_else(|| {
            missing_message(format!("{name}: verdef name offset {name_offset} is outside its string table"))
        })?;
        names.insert(version_index, version_name);
        if vd.vd_next == 0 {
            break;
        }
        let next = pos
            .checked_add(vd.vd_next as usize)
            .ok_or_else(|| missing_message(format!("{name}: verdef vd_next overflows")))?;
        if next.checked_add(std::mem::size_of::<Verdef>()).is_none_or(|next_end| next_end > end) {
            let offset = vd.vd_next;
            return Err(msg(format!("{name}: verdef vd_next offset {offset} leaves its section")));
        }
        pos = next;
    }
    Ok(names)
}
/// A DSO's .gnu.version_r as a map from version index (`vna_other`) to the
/// version a reference asks for and its library. A malformed table yields what was
/// read before the damage: the versions only sharpen a diagnostic.
fn parse_verneed<'link>(data: &'link [u8], sections: &'link [Shdr]) -> FxHashMap<u16, NeededVersion<'link>> {
    let mut names = FxHashMap::default();
    let Some(header) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERNEED) else {
        return names;
    };
    let strtab = (sections.get(header.sh_link as usize))
        .and_then(|strtab| {
            let start = usize::try_from(strtab.sh_offset).ok()?;
            data.get(start..start.checked_add(usize::try_from(strtab.sh_size).ok()?)?)
        })
        .unwrap_or_default();
    let base = header.sh_offset;
    let end = base.saturating_add(header.sh_size);
    let mut need = base;
    for _ in 0..header.sh_info {
        let Ok(&[verneed]) = cast_slice::<Verneed>(data, need, 1, "verneed") else {
            break;
        };
        let mut aux = need.saturating_add(u64::from(verneed.vn_aux));
        for _ in 0..verneed.vn_cnt {
            let Ok(&[vernaux]) = cast_slice::<Vernaux>(data, aux, 1, "vernaux") else {
                break;
            };
            if let Some(name) = c_str(strtab, u64::from(vernaux.vna_name)) {
                let file = c_str(strtab, u64::from(verneed.vn_file)).unwrap_or_default();
                names.insert(vernaux.vna_other & !VERSYM_HIDDEN, NeededVersion { name, file });
            }
            if vernaux.vna_next == 0 {
                break;
            }
            aux = aux.saturating_add(u64::from(vernaux.vna_next));
        }
        if verneed.vn_next == 0 {
            break;
        }
        need = need.saturating_add(u64::from(verneed.vn_next));
        if need >= end {
            break;
        }
    }
    names
}
fn linked_strtab<'a>(
    data: &'a [u8],
    sections: &[Shdr],
    link: usize,
    name: &str,
    source: &str,
    range_name: &str,
) -> Result<&'a [u8]> {
    let header = sections.get(link).ok_or_else(|| missing_message(format!("{name}: bad {source} strtab link")))?;
    if header.sh_type != SHT_STRTAB {
        let sh_type = header.sh_type;
        return Err(msg(format!("{name}: {source} string table has type {sh_type} (expected SHT_STRTAB)")));
    }
    let start = header.sh_offset as usize;
    start
        .checked_add(header.sh_size as usize)
        .and_then(|end| data.get(start..end))
        .ok_or_else(|| missing_message(format!("{name}: {range_name} out of range")))
}
fn c_str(strtab: &[u8], off: u64) -> Option<&[u8]> {
    let off = usize::try_from(off).ok()?;
    let rest = strtab.get(off..)?;
    if rest.is_empty() {
        return None;
    }
    Some(bald_input_name::c_str(rest, 0))
}
/// Validate a nonempty ELF string table's bounding NUL bytes. ELF also permits
/// an empty table, where only the no-name index zero is valid. A borrowed NUL
/// preserves that rule under the callers' existing bounds checks and name reads.
#[inline]
pub fn validate_elf_string_table<'a>(name: &str, table: &'a [u8], what: &str) -> Result<&'a [u8]> {
    if table.first() == Some(&0) && table.last() == Some(&0) {
        return Ok(table);
    }
    if table.is_empty() {
        return Ok(b"\0");
    }
    Err(msg(format!("{name}: {what} must begin and end with a NUL byte")))
}
#[cfg(test)]
mod string_tests {
    #[test]
    fn dso_strings_preserve_offsets_empty_names_and_unterminated_tails() {
        for table in [&b"\0name\0\xfftail\0"[..], &b"unterminated"[..], &b""[..]] {
            for offset in (0..=table.len() as u64).chain([u64::MAX]) {
                let expected = usize::try_from(offset)
                    .ok()
                    .and_then(|offset| table.get(offset..))
                    .filter(|rest| !rest.is_empty())
                    .map(|rest| &rest[..rest.iter().position(|&byte| byte == 0).unwrap_or(rest.len())]);
                assert_eq!(super::c_str(table, offset), expected);
            }
        }
    }
}

use bald_eh_frame_read::{Entry, Format, records_in};
use bald_elf_abi::Rela;
use bald_elf_types::{
    Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_MERGE, SHF_TLS, SHF_WRITE, SHT_PROGBITS, SHT_SYMTAB,
    SHT_X86_64_UNWIND, STT_SECTION,
};
use bald_icf_relocations::{field, preserved};
use bald_icf_types::{
    Cand, CandidateId, FdeRef, IcfMode, Target, fde_identity_end, h, merge_fragment,
};
use bald_input_types::{
    FileId, FileRef, InputSectionId, InputSymbolId, ObjectFile, SectionId, SymbolId,
};
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use std::hash::Hasher;
use std::sync::atomic::{AtomicU64, Ordering};

const SHT_LLVM_ADDRSIG: u32 = 0x6fff_4c03;

/// Input sections whose address the program may observe, decided for the
/// whole link as lld's `markAddrsigSymbols` does: every symbol a file's
/// SHT_LLVM_ADDRSIG table lists, including undefined ones, marks the section
/// that defines it; a file without the table (GCC, or `-fno-addrsig`) marks
/// its own sections and every global it names; exported definitions are
/// marked because another module may compare their addresses.
pub struct AddressSignificance {
    starts: Vec<usize>,
    bits: Vec<AtomicU64>,
    /// (file, section index, sh_link) of each table ignored as stale.
    stale: Vec<(FileId, usize, u32)>,
}

impl AddressSignificance {
    pub fn new(
        files: &[FileRef<'_>],
        resolution: &Resolution<'_>,
        exported: &[InputSectionId],
    ) -> Self {
        let mut starts = Vec::with_capacity(files.len());
        let mut slots = 0usize;
        for obj in files {
            starts.push(slots);
            slots += obj.sections.len();
        }
        let mut significance = Self {
            starts,
            bits: (0..slots.div_ceil(64)).map(|_| AtomicU64::new(0)).collect(),
            stale: Vec::new(),
        };
        let stale = files.par_iter().enumerate().filter_map(|(fi, obj)| {
            let file = FileId::from_usize_unchecked(fi);
            let mark_symbol = |index: usize| {
                if index < obj.first_global {
                    if let Some(section) = obj.sym_real_section(index) {
                        significance.mark(InputSectionId::new(file, section));
                    }
                    return;
                }
                let global = resolution.file_globals[fi][index - obj.first_global];
                if let Definition::Section(reference) = resolution.globals[global.index()].def
                    && let Some(section) =
                        files[reference.file.index()].sym_real_section(reference.sym.index())
                {
                    significance.mark(InputSectionId::new(reference.file, section));
                }
            };
            let (symbols, stale) = match addrsig_symbols(obj) {
                Addrsig::Symbols(symbols) => (Some(symbols), None),
                Addrsig::Stale(section, link) => (None, Some((file, section, link))),
                Addrsig::Missing => (None, None),
            };
            match symbols {
                Some(symbols) => symbols.into_iter().for_each(mark_symbol),
                None => {
                    for section in 0..obj.sections.len() {
                        significance.mark(InputSectionId::from_usize_unchecked(fi, section));
                    }
                    (obj.first_global..obj.symbols.len()).for_each(mark_symbol);
                }
            }
            stale
        });
        let stale = stale.collect();
        significance.stale = stale;
        for &section in exported {
            significance.mark(section);
        }
        significance
    }

    /// The SHT_LLVM_ADDRSIG tables ignored because their sh_link does not
    /// name the symbol table, as (file, section index, sh_link).
    pub fn stale_tables(&self) -> &[(FileId, usize, u32)] {
        &self.stale
    }

    fn slot(&self, section: InputSectionId) -> usize {
        self.starts[section.file().index()] + section.section().index()
    }

    fn mark(&self, section: InputSectionId) {
        let slot = self.slot(section);
        self.bits[slot / 64].fetch_or(1 << (slot % 64), Ordering::Relaxed);
    }

    pub fn contains(&self, section: InputSectionId) -> bool {
        let slot = self.slot(section);
        self.bits[slot / 64].load(Ordering::Relaxed) & 1 << (slot % 64) != 0
    }
}

enum Addrsig {
    /// The symbol indexes the table lists.
    Symbols(Vec<usize>),
    /// A table whose sh_link (here with its section index) is not the symbol
    /// table: `ld -r` and objcopy keep the section but not its indexes.
    Stale(usize, u32),
    /// No table, or one that does not decode.
    Missing,
}

/// A file's SHT_LLVM_ADDRSIG table. Without a usable one nothing in the file
/// is provably address-insignificant.
fn addrsig_symbols(obj: &ObjectFile) -> Addrsig {
    let Some((idx, table)) = obj
        .sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.sh_type == SHT_LLVM_ADDRSIG)
    else {
        return Addrsig::Missing;
    };
    let link = table.sh_link;
    if obj
        .sections
        .get(link as usize)
        .is_none_or(|symtab| link == 0 || symtab.sh_type != SHT_SYMTAB)
    {
        return Addrsig::Stale(idx, link);
    }
    let Ok(data) = obj.section_bytes(idx) else {
        return Addrsig::Missing;
    };
    let mut symbols = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        // ULEB128 symbol index.
        let Ok(v) = bald_binary_read::leb128::read_uleb128(data, &mut pos) else {
            return Addrsig::Missing;
        };
        if (v as usize) < obj.symbols.len() {
            symbols.push(v as usize);
        }
    }
    Addrsig::Symbols(symbols)
}

/// A file's FDEs grouped by the section they describe, in record order.
/// One sorted table replaces a small vector allocation per function.
pub struct FdeIndex {
    sections: Vec<u32>,
    fdes: Vec<FdeRef>,
}

impl FdeIndex {
    pub fn get(&self, section: SectionId) -> &[FdeRef] {
        let key = section.index() as u32;
        let start = self.sections.partition_point(|&s| s < key);
        let end = start + self.sections[start..].partition_point(|&s| s == key);
        &self.fdes[start..end]
    }
}

/// Per-section FDE attribution for one file: each FDE's pc_begin relocation
/// resolved to its target section. None when .eh_frame does not parse
/// cleanly — an FDE we cannot attribute could belong to any section, so the
/// whole file is then ineligible.
pub fn fde_index(obj: &ObjectFile, eh_frames: &[SectionId]) -> Option<FdeIndex> {
    let mut map: Vec<(u32, FdeRef)> = Vec::new();
    for &section in eh_frames {
        let ei = section.index();
        let bytes = obj.section_bytes(ei).ok()?;
        let relas = obj.relas_for(ei).ok()?;
        let relocations_sorted = relas
            .windows(2)
            .all(|pair| pair[0].r_offset <= pair[1].r_offset);
        // off -> (len, relocation range)
        let mut cies: FxHashMap<u32, (u32, (u32, u32))> = FxHashMap::default();
        // Records come in offset order, so in a sorted table each one's
        // relocations start where the previous record's search stopped.
        let mut cursor = 0usize;
        let mut range = |offset: u32, len: u32| {
            if !relocations_sorted {
                return (0, 0);
            }
            let (start, end) = (u64::from(offset), u64::from(offset) + u64::from(len));
            while relas.get(cursor).is_some_and(|rela| rela.r_offset < start) {
                cursor += 1;
            }
            let count = relas[cursor..]
                .iter()
                .take_while(|rela| rela.r_offset < end)
                .count();
            (cursor as u32, count as u32)
        };
        for entry in records_in(bytes, obj.big_endian) {
            let record = match entry.ok()? {
                Entry::Terminator { .. } => break,
                Entry::Record(record) => record,
            };
            if record.format() != Format::Dwarf32 {
                return None; // 64-bit DWARF records: out of scope
            }
            let pos = record.offset();
            let pos_u32 = u32::try_from(pos).ok()?;
            let record_len = u32::try_from(record.total_len()).ok()?;
            if record.is_cie() {
                cies.insert(pos_u32, (record_len, range(pos_u32, record_len)));
            } else {
                let cie_off = u32::try_from(record.id_offset())
                    .ok()?
                    .checked_sub(record.id().try_into().ok()?)?;
                let (cie_len, cie_relas) = *cies.get(&cie_off)?;
                let fde_relas = range(pos_u32, record_len);
                // pc_begin follows the record's CIE-pointer field.
                let want = (record.id_offset() + 4) as u64;
                let r = if relocations_sorted {
                    let (first, count) = fde_relas;
                    relas[first as usize..(first + count) as usize]
                        .iter()
                        .find(|r| r.r_offset == want)?
                } else {
                    relas
                        .binary_search_by_key(&want, |r| r.r_offset)
                        .ok()
                        .map(|i| &relas[i])?
                };
                let si = r.sym() as usize;
                if si >= obj.symbols.len() {
                    return None;
                }
                let target = obj.sym_real_section(si)?;
                map.push((
                    target.index() as u32,
                    FdeRef {
                        eh_shndx: SectionId::from_usize_unchecked(ei),
                        off: pos_u32,
                        len: record_len,
                        cie_off,
                        cie_len,
                        relocations_sorted,
                        fde_relas,
                        cie_relas,
                    },
                ));
            }
        }
    }
    // Stable: each section keeps its FDEs in record order.
    map.sort_by_key(|&(section, _)| section);
    let (sections, fdes) = map.into_iter().unzip();
    Some(FdeIndex { sections, fdes })
}

/// Candidate id of every input section, stored densely per file.
pub struct CandidateIds {
    mergeable: Vec<Vec<bool>>,
    /// First slot of each file's sections in `ids`.
    starts: Vec<usize>,
    /// Candidate id per section, or `u32::MAX` for a non-candidate.
    ids: Vec<u32>,
}

impl CandidateIds {
    /// Layout's merge eligibility, checked once per input section.
    #[inline]
    fn mergeable(&self, section: InputSectionId) -> bool {
        self.mergeable[section.file().index()]
            .get(section.section().index())
            .copied()
            .unwrap_or(false)
    }
    #[inline]
    fn get(&self, section: InputSectionId) -> Option<CandidateId> {
        let start = *self.starts.get(section.file().index())?;
        let end = self
            .starts
            .get(section.file().index() + 1)
            .copied()
            .unwrap_or(self.ids.len());
        let slot = start + section.section().index();
        (slot < end)
            .then(|| self.ids[slot])
            .filter(|&id| id != u32::MAX)
            .map(|id| CandidateId::from_usize_unchecked(id as usize))
    }
}

/// Per-file exception-table index: `.gcc_except_table.<suffix>` by suffix,
/// and whether a bare `.gcc_except_table` exists.
pub type LsdaIndex<'link> = (FxHashMap<&'link [u8], SectionId>, bool);

pub struct CandidateLocations<'link> {
    pub ids: CandidateIds,
    pub order: Vec<InputSectionId>,
    /// Per file: its exception tables (see `LsdaIndex`).
    pub lsda_indexes: Vec<LsdaIndex<'link>>,
    /// Per file: its `.eh_frame` sections, for `fde_index`.
    pub eh_frames: Vec<Vec<SectionId>>,
}

/// One file's candidates, exception tables and unwind sections, from a single
/// walk of its section headers. Files without candidates skip the rest: their
/// exception and unwind tables are only read for their own candidates.
struct FileScan<'link> {
    mergeable: Vec<bool>,
    candidates: Vec<SectionId>,
    lsda: LsdaIndex<'link>,
    eh_frames: Vec<SectionId>,
}

/// `significant` is None when no address matters (`--icf=all
/// --ignore-data-address-equality`). Under `safe` it rules out every
/// significant section; under `all` only significant data, as in lld: folding
/// a function is that option's documented contract, a constant's is not.
pub fn collect_candidates<'link>(
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    mode: IcfMode,
    keep_unique: &FxHashSet<InputSectionId>,
    significant: Option<&AddressSignificance>,
) -> CandidateLocations<'link> {
    let scans: Vec<FileScan<'link>> = files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let mut scan = FileScan {
                mergeable: Vec::new(),
                candidates: Vec::new(),
                lsda: (FxHashMap::default(), false),
                eh_frames: Vec::new(),
            };
            let is_significant = |si: usize| {
                significant
                    .is_some_and(|set| set.contains(InputSectionId::from_usize_unchecked(fi, si)))
            };
            let dead = discarded[fi].as_deref();
            for (si, s) in obj.sections.iter().enumerate() {
                // Symbol, string, relocation, group and addrsig tables are
                // none of the three; their names (relocation sections mirror
                // their targets' long names, unmeasured at parse) are never
                // read.
                if !obj.sec_class.get(si).is_none_or(|class| class.named()) {
                    continue;
                }
                if s.sh_flags & SHF_MERGE != 0 {
                    if scan.mergeable.is_empty() {
                        scan.mergeable.resize(obj.sections.len(), false);
                    }
                    scan.mergeable[si] = obj.section_bytes(si).is_ok_and(|bytes| {
                        bald_merge_eligibility::is_mergeable(
                            s,
                            bytes,
                            obj.relocation_count(si) != 0,
                        )
                    });
                }
                let name = obj.section_name(s);
                if let Some(suffix) = name.strip_prefix(b".gcc_except_table.") {
                    scan.lsda
                        .0
                        .insert(suffix, SectionId::from_usize_unchecked(si));
                    continue;
                } else if name == b".gcc_except_table" {
                    scan.lsda.1 = true;
                    continue;
                }
                if name == b".eh_frame"
                    && matches!(s.sh_type, SHT_PROGBITS | SHT_X86_64_UNWIND)
                    && s.sh_size != 0
                {
                    scan.eh_frames.push(SectionId::from_usize_unchecked(si));
                    continue;
                }
                if s.sh_type != SHT_PROGBITS || s.sh_size == 0 {
                    continue;
                }
                // Whole-function .text sections, and under `all` also
                // whole-object read-only data. The name gates matter:
                // .init/.fini are fragments concatenated positionally,
                // and crtn.o's .fini epilogue is byte-identical to its
                // .init one. SHF_MERGE data has its own fragment-level
                // dedup and stays out. `.data.rel.ro` is writable only
                // until the loader has relocated it, so it folds as
                // read-only data under either mode, as in lld.
                let text = (name == b".text" || name.starts_with(b".text."))
                    && s.sh_flags & SHF_EXECINSTR != 0;
                let relro = name == b".data.rel.ro" || name.starts_with(b".data.rel.ro.");
                let rodata = (relro
                    || (mode == IcfMode::All
                        && (name == b".rodata" || name.starts_with(b".rodata."))))
                    && s.sh_flags & (SHF_EXECINSTR | SHF_MERGE | SHF_TLS) == 0;
                if (text || rodata)
                    && s.sh_flags & SHF_ALLOC != 0
                    && (s.sh_flags & SHF_WRITE == 0 || relro)
                    && !dead.is_some_and(|d| d[si])
                    // --keep-unique: named as something that must not
                    // share an address with an identical twin.
                    && !keep_unique.contains(&InputSectionId::from_usize_unchecked(fi, si))
                    && !((mode == IcfMode::Safe || rodata) && is_significant(si))
                {
                    scan.candidates.push(SectionId::from_usize_unchecked(si));
                }
            }
            if scan.candidates.is_empty() {
                scan.lsda.0 = FxHashMap::default();
                scan.eh_frames = Vec::new();
            }
            scan
        })
        .collect();
    let mut mergeable = Vec::with_capacity(files.len());
    let mut per_file = Vec::with_capacity(files.len());
    let mut lsda_indexes = Vec::with_capacity(files.len());
    let mut eh_frames = Vec::with_capacity(files.len());
    for scan in scans {
        mergeable.push(scan.mergeable);
        per_file.push(scan.candidates);
        lsda_indexes.push(scan.lsda);
        eh_frames.push(scan.eh_frames);
    }
    // Number candidates in file order and fill each file's dense slots in
    // parallel.
    let mut starts = Vec::with_capacity(files.len());
    let mut first_ids = Vec::with_capacity(files.len());
    let (mut slots, mut candidates) = (0usize, 0usize);
    for (obj, secs) in files.iter().zip(&per_file) {
        starts.push(slots);
        first_ids.push(candidates);
        slots += obj.sections.len();
        candidates += secs.len();
    }
    let mut ids = vec![u32::MAX; slots];
    let mut rest = ids.as_mut_slice();
    let mut file_slots = Vec::with_capacity(files.len());
    for obj in files {
        let (head, tail) = std::mem::take(&mut rest).split_at_mut(obj.sections.len());
        file_slots.push(head);
        rest = tail;
    }
    file_slots
        .into_par_iter()
        .zip(&per_file)
        .zip(&first_ids)
        .for_each(|((slots, secs), &first)| {
            for (offset, si) in secs.iter().enumerate() {
                slots[si.index()] = (first + offset) as u32;
            }
        });
    let order = bald_parallel_write::par_flatten(
        per_file
            .into_par_iter()
            .enumerate()
            .map(|(fi, secs)| {
                secs.into_iter()
                    .map(|si| InputSectionId::new(FileId::from_usize_unchecked(fi), si))
                    .collect()
            })
            .collect(),
    );
    CandidateLocations {
        ids: CandidateIds {
            starts,
            ids,
            mergeable,
        },
        order,
        lsda_indexes,
        eh_frames,
    }
}

/// `.gcc_except_table.<suffix>` sections map back to their matching
/// `.text.<suffix>` candidate. A bare exception table makes a bare `.text`
/// unattributable and therefore ineligible for folding.
pub struct CandidateContext<'a> {
    pub relocations: RelocationContext<'a>,
    pub fde_indexes: &'a [Option<FdeIndex>],
    pub lsda_indexes: &'a [LsdaIndex<'a>],
}

#[derive(Clone, Copy)]
pub struct RelocationContext<'a> {
    pub binding: bald_layout_dyn_common::binding::BindingPolicy<'a>,
    pub files: &'a [FileRef<'a>],
    pub resolution: &'a Resolution<'a>,
    pub candidate_ids: &'a CandidateIds,
    pub globals: &'a GlobalTargets,
    pub arch: Arch,
}

/// Each referenced global's target before its addend, filled the first time
/// a candidate's relocation reaches it. Later references read one record
/// instead of chasing the definition into the defining object's symbol and
/// section tables. Globals no candidate references are never touched, so
/// (unlike a table built for every global) the zeroed allocation costs
/// nothing for them.
///
/// Per global: a tag word (ready bit, kind, merge section-symbol bit and the
/// candidate or section identity) and a value word. Concurrent fillers write
/// identical words, so a reader that sees the ready bit reads a valid value.
pub struct GlobalTargets(Vec<AtomicU64>);

const READY: u64 = 1 << 63;
const KIND_SHIFT: u32 = 61;
const KIND_CAND: u64 = 0;
const KIND_MERGE: u64 = 1;
const KIND_SECTION: u64 = 2;
const KIND_GLOBAL: u64 = 3;
const IS_SECTION_SYMBOL: u64 = 1 << 60;
/// Section indexes at or above this are not cached (they would overlap the
/// flag bits); such references resolve through the slow path every time.
const SECTION_LIMIT: u32 = 1 << 28;

const _: () = assert!(
    std::mem::size_of::<u64>() == std::mem::size_of::<AtomicU64>()
        && std::mem::align_of::<u64>() == std::mem::align_of::<AtomicU64>()
);

impl GlobalTargets {
    pub fn new(globals: usize) -> Self {
        // A zeroed vector comes from zeroed pages; only the entries that
        // candidates reference are ever touched.
        let mut words = std::mem::ManuallyDrop::new(vec![0u64; globals * 2]);
        let (pointer, length, capacity) = (words.as_mut_ptr(), words.len(), words.capacity());
        // SAFETY: AtomicU64 has u64's size, alignment and bit validity (checked
        // above), so the allocation is a valid Vec<AtomicU64> with the same
        // layout; `words` is never dropped.
        Self(unsafe { Vec::from_raw_parts(pointer.cast::<AtomicU64>(), length, capacity) })
    }
}

fn encode_section(kind: u64, section: InputSectionId, is_section: bool) -> Option<u64> {
    (section.section().get() < SECTION_LIMIT).then(|| {
        kind << KIND_SHIFT
            | if is_section { IS_SECTION_SYMBOL } else { 0 }
            | u64::from(section.section().get()) << 32
            | u64::from(section.file().get())
    })
}

fn decode_section(tag: u64) -> InputSectionId {
    InputSectionId::from_u32(tag as u32, (tag >> 32) as u32 & (SECTION_LIMIT - 1))
}

/// A reference to `global` (index `id`) before its addend, as a target
/// record: kind tag and value.
fn resolve_global(context: &RelocationContext<'_>, id: usize) -> (u64, u64) {
    let global = (KIND_GLOBAL << KIND_SHIFT) | READY;
    if context
        .binding
        .preemptible_definition(context.files, context.resolution, id)
    {
        return (global, 0);
    }
    let Definition::Section(reference) = context.resolution.globals[id].def else {
        return (global, 0);
    };
    let object = &context.files[reference.file.index()];
    let symbol = &object.symbols[reference.sym.index()];
    let Some(section) = object.sym_real_section(reference.sym.index()) else {
        return (global, 0);
    };
    let target = InputSectionId::new(reference.file, section);
    let value = symbol.st_value;
    let tag = if let Some(candidate) = context.candidate_ids.get(target) {
        Some(KIND_CAND << KIND_SHIFT | candidate.index() as u64)
    } else if context.candidate_ids.mergeable(target) {
        encode_section(KIND_MERGE, target, symbol.sym_type() == STT_SECTION)
    } else {
        encode_section(KIND_SECTION, target, false)
    };
    // An uncacheable section index keeps its full identity in an unready tag.
    tag.map_or((!READY, value), |tag| (tag | READY, value))
}

#[inline(always)]
fn global_target(context: &RelocationContext<'_>, id: usize, addend: u64) -> Target {
    let slots = &context.globals.0[id * 2..id * 2 + 2];
    let mut tag = slots[0].load(Ordering::Acquire);
    let value;
    if tag & READY != 0 {
        value = slots[1].load(Ordering::Relaxed);
    } else {
        let resolved = resolve_global(context, id);
        if resolved.0 & READY != 0 {
            slots[1].store(resolved.1, Ordering::Relaxed);
            slots[0].store(resolved.0, Ordering::Release);
        } else {
            return slow_global_target(context, id, addend);
        }
        (tag, value) = resolved;
    }
    match tag >> KIND_SHIFT & 3 {
        KIND_CAND => Target::Cand(
            CandidateId::from_usize_unchecked(tag as u32 as usize),
            value.wrapping_add(addend),
        ),
        KIND_MERGE => merge_target(
            decode_section(tag),
            value,
            tag & IS_SECTION_SYMBOL != 0,
            addend,
        ),
        KIND_SECTION => Target::Section(decode_section(tag), value.wrapping_add(addend)),
        _ => Target::Global(id as u32, addend),
    }
}

/// The uncached resolution, for a definition whose section index does not fit
/// a tag.
#[cold]
fn slow_global_target(context: &RelocationContext<'_>, id: usize, addend: u64) -> Target {
    let Definition::Section(reference) = context.resolution.globals[id].def else {
        return Target::Global(id as u32, addend);
    };
    let object = &context.files[reference.file.index()];
    let symbol = &object.symbols[reference.sym.index()];
    let Some(section) = object.sym_real_section(reference.sym.index()) else {
        return Target::Global(id as u32, addend);
    };
    let target = InputSectionId::new(reference.file, section);
    if let Some(candidate) = context.candidate_ids.get(target) {
        Target::Cand(candidate, symbol.st_value.wrapping_add(addend))
    } else if context.candidate_ids.mergeable(target) {
        merge_target(
            target,
            symbol.st_value,
            symbol.sym_type() == STT_SECTION,
            addend,
        )
    } else {
        Target::Section(target, symbol.st_value.wrapping_add(addend))
    }
}

// Inlined, with global_target, into the code relocation loop, which they
// dominate: a second caller (the unwind records') would otherwise leave
// them calls there.
#[inline(always)]
pub fn relocation_target(
    context: &RelocationContext<'_>,
    file: FileId,
    obj: &ObjectFile,
    rela: &Rela,
) -> Option<Target> {
    let symbol_index = SymbolId::from_u32(rela.sym()).index();
    let symbol = obj.symbols.get(symbol_index)?;
    let addend = rela.r_addend as u64;
    // SIZE fields use Z + A, independent of the symbol's address and of
    // whether its section can fold. Loader-bound sizes retain name identity.
    if bald_reloc::size_site(context.arch, rela.rtype()) {
        if symbol_index >= obj.first_global {
            let id = context.resolution.file_globals[file.index()][symbol_index - obj.first_global];
            if matches!(
                context.resolution.globals[id.index()].def,
                Definition::Dynamic { .. } | Definition::WeakUndef | Definition::DeferredUndef
            ) || context.binding.preemptible_definition(
                context.files,
                context.resolution,
                id.index(),
            ) {
                return Some(Target::Global(id.get(), addend));
            }
        }
        let size = bald_reloc::symbol_size(
            context.files,
            obj,
            context.resolution,
            InputSymbolId::new(file, SymbolId::from_u32(rela.sym())),
        );
        return Some(Target::Absolute(size, addend));
    }
    if symbol_index >= obj.first_global {
        let global = context.resolution.file_globals[file.index()][symbol_index - obj.first_global];
        return Some(global_target(context, global.index(), addend));
    }
    let Some(section) = obj.sym_real_section(symbol_index) else {
        return Some(Target::Absolute(symbol.st_value, addend));
    };
    let target = InputSectionId::new(file, section);
    let value = symbol.st_value;
    Some(match context.candidate_ids.get(target) {
        Some(candidate) => Target::Cand(candidate, value.wrapping_add(addend)),
        None if context.candidate_ids.mergeable(target) => {
            merge_target(target, value, symbol.sym_type() == STT_SECTION, addend)
        }
        None => Target::Section(target, value.wrapping_add(addend)),
    })
}

/// A merge-section target. A section symbol's addend selects the fragment; a
/// named symbol's fragment is at its value, and the addend is the addressing
/// correction applied after it.
fn merge_target(section: InputSectionId, value: u64, is_section: bool, addend: u64) -> Target {
    if is_section {
        Target::Merge(section, value.wrapping_add(addend), 0)
    } else {
        Target::Merge(section, value, addend)
    }
}

/// Content hashes only route exact ICF comparisons. Hash contiguous bytes in
/// machine-word blocks instead of running the scalar avalanche for every byte.
fn hash_bytes(seed: &mut u64, bytes: &[u8]) {
    if !bytes.is_empty() {
        let mut hash = FxHasher::default();
        hash.write(bytes);
        *seed = h(*seed, hash.finish());
    }
}

fn hash_relocation_stream(
    context: &RelocationContext<'_>,
    file: FileId,
    obj: &ObjectFile,
    section: SectionId,
    seed: &mut u64,
    targets: &mut Vec<Target>,
) -> Option<()> {
    let bytes = obj.section_bytes(section.index()).ok()?;
    let relas = obj.relas_for(section.index()).ok()?;
    *seed = h(*seed, bytes.len() as u64);
    let mut position = 0usize;
    targets.reserve(relas.len());
    for rela in relas {
        let offset = rela.r_offset as usize;
        let end = offset.min(bytes.len());
        hash_bytes(seed, &bytes[position.min(end)..end]);
        *seed = h(*seed, preserved(context.arch, rela.rtype(), bytes, offset));
        position = position.max(offset + field(context.arch, rela.rtype()).0);
        *seed = h(*seed, rela.r_offset);
        *seed = h(*seed, rela.rtype() as u64);
        targets.push(relocation_target(context, file, obj, rela)?);
    }
    hash_bytes(seed, &bytes[position.min(bytes.len())..]);
    Some(())
}

/// Hash one CFI record; `visit` gives each of its relocations a value to
/// hash beyond the field's offset, type and preserved bits.
#[expect(
    clippy::too_many_arguments,
    reason = "the record's extent and its relocation visitor stay explicit"
)]
fn hash_cfi_record(
    seed: &mut u64,
    bytes: &[u8],
    relas: &[Rela],
    arch: Arch,
    offset: u32,
    len: u32,
    is_fde: bool,
    mut visit: impl FnMut(&Rela) -> Option<u64>,
) -> Option<()> {
    let start = offset as usize;
    let end = (start + len as usize).min(bytes.len());
    let mut position = start;
    let hash_range = |from: usize, to: usize, seed: &mut u64| {
        let from = from.min(to);
        if is_fde && from < start + 8 {
            // Neither the length (which counts padding) nor the
            // self-relative CIE pointer is part of fold identity.
            hash_bytes(seed, &bytes[from.max(start + 8).min(to)..to]);
        } else {
            hash_bytes(seed, &bytes[from..to]);
        }
    };
    for rela in relas {
        let relocation_offset = rela.r_offset as usize;
        if relocation_offset < start || relocation_offset >= end {
            continue;
        }
        hash_range(position, relocation_offset, seed);
        *seed = h(*seed, (relocation_offset - start) as u64);
        *seed = h(*seed, rela.rtype() as u64);
        *seed = h(
            *seed,
            preserved(arch, rela.rtype(), bytes, relocation_offset),
        );
        *seed = h(*seed, visit(rela)?);
        position = position.max(relocation_offset + field(arch, rela.rtype()).0);
    }
    let end = if is_fde {
        fde_identity_end(bytes, position.max(start + 8), end)
    } else {
        end
    };
    hash_range(position, end, seed);
    Some(())
}

/// Hash each FDE and its CIE, and collect the targets of their relocations,
/// so records that differ only in what they point at (the LSDA, the
/// personality) stay apart. pc_begin is hashed (and compared by the exact
/// check) as its offset into the function, so several FDEs in one section
/// pair by position; a reference into the function's own LSDA becomes an
/// offset into it. Returns that LSDA: `lsda` when its name pairs the
/// function with one, else (when `find_lsda`) the exception table the FDEs
/// point into — GCC's cold part `.text.unlikely.<name>` shares
/// `.gcc_except_table.<name>` with the hot part. None (ineligible) when they
/// point into several.
fn hash_cfi(
    context: &RelocationContext<'_>,
    section: InputSectionId,
    mut lsda: Option<SectionId>,
    find_lsda: bool,
    fdes: &[FdeRef],
    seed: &mut u64,
    targets: &mut Vec<Target>,
) -> Option<Option<SectionId>> {
    let file = section.file();
    let obj = &context.files[file.index()];
    let named = lsda.is_some();
    // A relocation can reach into another object (the CIE's personality
    // pointer resolves to the DW.ref.* COMDAT copy kept elsewhere), so name
    // the section in the object that owns it.
    let is_exception_table = |section: InputSectionId| {
        let owner = &context.files[section.file().index()];
        owner
            .section_name(&owner.sections[section.section().index()])
            .starts_with(b".gcc_except_table")
    };
    for fde in fdes {
        let bytes = obj.section_bytes(fde.eh_shndx.index()).ok()?;
        let relas = obj.relas_for(fde.eh_shndx.index()).ok()?;
        for (cie, offset, len) in [(false, fde.off, fde.len), (true, fde.cie_off, fde.cie_len)] {
            let visit = |rela: &Rela| {
                if !cie && rela.r_offset == u64::from(offset) + 8 {
                    // fde_index attributed the record by this symbol's section.
                    let symbol = obj.symbols.get(rela.sym() as usize)?;
                    return Some(symbol.st_value.wrapping_add(rela.r_addend as u64));
                }
                let target = relocation_target(context, file, obj, rela)?;
                let Target::Section(target_section, offset) = target else {
                    targets.push(target);
                    return Some(0);
                };
                let own = target_section.file() == file
                    && match lsda {
                        Some(lsda) => lsda == target_section.section(),
                        None => !cie && find_lsda && is_exception_table(target_section),
                    };
                if own {
                    lsda = Some(target_section.section());
                    targets.push(Target::Lsda(offset));
                } else if !named && lsda.is_some() && is_exception_table(target_section) {
                    return None; // FDEs pointing into several exception tables
                } else {
                    targets.push(target);
                }
                Some(0)
            };
            let relas = fde.record_relocations(relas, cie);
            hash_cfi_record(seed, bytes, relas, context.arch, offset, len, !cie, visit)?;
        }
    }
    Some(lsda)
}

pub fn build_candidate(context: &CandidateContext<'_>, section: InputSectionId) -> Option<Cand> {
    let relocations = &context.relocations;
    let file = section.file();
    let input = section.section();
    let obj = &relocations.files[file.index()];
    let section_header = &obj.sections[input.index()];
    let name = obj.section_name(section_header);
    let (lsdas, has_bare_lsda) = &context.lsda_indexes[file.index()];
    let lsda = match name.strip_prefix(b".text.") {
        Some(suffix) => lsdas.get(suffix).copied(),
        None if name == b".text" && *has_bare_lsda => return None,
        None => None,
    };
    let fdes = context.fde_indexes[file.index()]
        .as_ref()?
        .get(input)
        .to_vec();
    let mut seed = h(0xB0_1D, 0);
    // Executable, read-only and RELRO candidates land in different output
    // sections and must never share a class.
    seed = h(seed, section_header.sh_flags & (SHF_EXECINSTR | SHF_WRITE));
    let mut targets = Vec::with_capacity(obj.relocation_count(input.index()));
    hash_relocation_stream(relocations, file, obj, input, &mut seed, &mut targets)?;
    let find_lsda = !lsdas.is_empty() || *has_bare_lsda;
    let lsda = hash_cfi(
        relocations,
        section,
        lsda,
        find_lsda,
        &fdes,
        &mut seed,
        &mut targets,
    )?;
    if let Some(lsda) = lsda {
        hash_relocation_stream(relocations, file, obj, lsda, &mut seed, &mut targets)?;
    }
    // Bucket by static relocation identities too, so many equal instruction
    // streams calling distinct external symbols do not require pairwise scans.
    for target in &targets {
        seed = h(
            seed,
            match *target {
                Target::Cand(_, offset) => h(1, offset),
                Target::Lsda(offset) => h(7, offset),
                Target::Absolute(value, addend) => h(h(2, value), addend),
                Target::Global(id, addend) => h(h(3, id as u64), addend),
                Target::Section(section, offset) => h(
                    h(
                        h(4, section.file().get() as u64),
                        section.section().get() as u64,
                    ),
                    offset,
                ),
                Target::Merge(section, offset, extra) => {
                    match merge_fragment(
                        relocations.files[section.file().index()],
                        section.section(),
                        offset,
                    ) {
                        Some((bytes, delta)) => {
                            let mut hash = h(h(5, delta), extra);
                            let object = relocations.files[section.file().index()];
                            let name =
                                object.section_name(&object.sections[section.section().index()]);
                            // The common .rodata namespace is implicit. Hash
                            // other output names to avoid pairwise comparisons
                            // of equal fragments in many custom sections.
                            if name != b".rodata" && !name.starts_with(b".rodata.") {
                                let name = bald_layout_bin_names::output_name(name);
                                if name != b".rodata" {
                                    hash_bytes(&mut hash, name);
                                }
                            }
                            hash_bytes(&mut hash, bytes);
                            hash
                        }
                        None => h(
                            h(
                                h(
                                    h(6, section.file().get() as u64),
                                    section.section().get() as u64,
                                ),
                                offset,
                            ),
                            extra,
                        ),
                    }
                }
            },
        );
    }
    Some(Cand {
        section,
        lsda,
        fdes,
        seed,
        targets,
    })
}

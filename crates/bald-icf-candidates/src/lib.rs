use bald_eh_frame_read::{Entry, Format, records_in};
use bald_elf::{
    Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_MERGE, SHF_TLS, SHF_WRITE, SHT_CREL, SHT_GROUP, SHT_NULL,
    SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, STT_SECTION,
};
use bald_elf_abi::Rela;
use bald_icf_relocations::{field, preserved};
use bald_icf_types::{Cand, CandidateId, FdeRef, IcfMode, Target, h, merge_fragment};
use bald_input_types::{FileId, FileRef, InputSectionId, ObjectFile, SectionId, SymbolId};
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use std::hash::Hasher;

const SHT_LLVM_ADDRSIG: u32 = 0x6fff_4c03;

/// Address-significant section set for one file under `safe`: sections
/// containing any symbol listed in SHT_LLVM_ADDRSIG. Files WITHOUT the
/// table return None — every section is treated address-significant.
fn addrsig_sections(obj: &ObjectFile) -> Option<Vec<bool>> {
    let (idx, _) = obj
        .sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.sh_type == SHT_LLVM_ADDRSIG)?;
    let data = obj.section_bytes(idx).ok()?;
    let mut sig = vec![false; obj.sections.len()];
    let mut pos = 0usize;
    while pos < data.len() {
        // ULEB128 symbol index.
        let v = bald_binary_read::leb128::read_uleb128(data, &mut pos).ok()?;
        if (v as usize) < obj.symbols.len()
            && let Some(x) = obj.sym_real_section(v as usize)
            && x.index() < sig.len()
        {
            sig[x.index()] = true;
        }
    }
    Some(sig)
}

/// A file's FDEs grouped by the section they describe, in record order.
/// One sorted table replaces a small vector allocation per function.
pub struct FdeIndex {
    sections: Vec<u32>,
    fdes: Vec<FdeRef>,
}

impl FdeIndex {
    fn get(&self, section: SectionId) -> &[FdeRef] {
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
pub fn fde_index(obj: &ObjectFile) -> Option<FdeIndex> {
    let mut map: Vec<(u32, FdeRef)> = Vec::new();
    for (ei, shdr) in obj.sections.iter().enumerate() {
        if shdr.sh_type != SHT_PROGBITS
            || shdr.sh_size == 0
            || obj.section_name(shdr) != b".eh_frame"
        {
            continue;
        }
        let bytes = obj.section_bytes(ei).ok()?;
        let relas = obj.relas_for(ei).ok()?;
        let relocations_sorted = relas
            .windows(2)
            .all(|pair| pair[0].r_offset <= pair[1].r_offset);
        let mut cies: FxHashMap<u32, u32> = FxHashMap::default(); // off -> len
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
                cies.insert(pos_u32, record_len);
            } else {
                let cie_off = u32::try_from(record.id_offset())
                    .ok()?
                    .checked_sub(record.id().try_into().ok()?)?;
                let cie_len = *cies.get(&cie_off)?;
                // pc_begin follows the record's CIE-pointer field.
                let want = (record.id_offset() + 4) as u64;
                let r = relas
                    .binary_search_by_key(&want, |r| r.r_offset)
                    .ok()
                    .map(|i| &relas[i])?;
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
    /// First slot of each file's sections in `ids`.
    starts: Vec<usize>,
    /// Candidate id per section, or `u32::MAX` for a non-candidate.
    ids: Vec<u32>,
}

impl CandidateIds {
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

pub struct CandidateLocations {
    pub ids: CandidateIds,
    pub order: Vec<InputSectionId>,
}

pub fn collect_candidates(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    mode: IcfMode,
    keep_unique: &FxHashSet<InputSectionId>,
) -> CandidateLocations {
    let per_file: Vec<Vec<SectionId>> = files
        .par_iter()
        .enumerate()
        .map(|(fi, obj)| {
            let sig = if mode == IcfMode::Safe {
                match addrsig_sections(obj) {
                    Some(s) => Some(s),
                    // No addrsig table: nothing in this object is provably
                    // address-insignificant.
                    None => return Vec::new(),
                }
            } else {
                None
            };
            let dead = discarded[fi].as_deref();
            obj.sections
                .iter()
                .enumerate()
                .filter(|(si, s)| {
                    // Whole-function .text sections, and under `all` also
                    // whole-object read-only data. The name gates matter:
                    // .init/.fini are fragments concatenated positionally,
                    // and crtn.o's .fini epilogue is byte-identical to its
                    // .init one. SHF_MERGE data has its own fragment-level
                    // dedup and stays out. The header tests come first so
                    // other sections' names are never read.
                    if s.sh_type != SHT_PROGBITS
                        || s.sh_flags & SHF_ALLOC == 0
                        || s.sh_flags & SHF_WRITE != 0
                        || s.sh_size == 0
                    {
                        return false;
                    }
                    let name = obj.section_name(s);
                    let text = (name == b".text" || name.starts_with(b".text."))
                        && s.sh_flags & SHF_EXECINSTR != 0;
                    let rodata = mode == IcfMode::All
                        && (name == b".rodata" || name.starts_with(b".rodata."))
                        && s.sh_flags & (SHF_EXECINSTR | SHF_MERGE | SHF_TLS) == 0;
                    (text || rodata)
                        && !dead.is_some_and(|d| d[*si])
                        // --keep-unique: named as something that must not
                        // share an address with an identical twin.
                        && !keep_unique.contains(&InputSectionId::from_usize_unchecked(fi, *si))
                        && !sig.as_ref().is_some_and(|g| g[*si])
                })
                .map(|(si, _)| SectionId::from_usize_unchecked(si))
                .collect()
        })
        .collect();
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
        ids: CandidateIds { starts, ids },
        order,
    }
}

/// Map `.gcc_except_table.<suffix>` sections back to their matching
/// `.text.<suffix>` candidate. A bare exception table makes a bare `.text`
/// unattributable and therefore ineligible for folding.
pub fn lsda_indexes<'link>(
    files: &[FileRef<'link>],
) -> Vec<(FxHashMap<&'link [u8], SectionId>, bool)> {
    files
        .par_iter()
        .map(|obj| {
            let mut map: FxHashMap<&'link [u8], SectionId> = FxHashMap::default();
            let mut bare = false;
            for (si, section) in obj.sections.iter().enumerate() {
                // Relocation, symbol, string and group tables cannot be
                // exception tables; their names (relocation sections mirror
                // their long targets' names, and parse leaves them unmeasured)
                // are never read.
                if matches!(
                    section.sh_type,
                    SHT_NULL | SHT_SYMTAB | SHT_STRTAB | SHT_RELA | SHT_REL | SHT_CREL | SHT_GROUP
                ) {
                    continue;
                }
                let name = obj.section_name(section);
                if let Some(suffix) = name.strip_prefix(b".gcc_except_table.") {
                    map.insert(suffix, SectionId::from_usize_unchecked(si));
                } else if name == b".gcc_except_table" {
                    bare = true;
                }
            }
            (map, bare)
        })
        .collect()
}

pub struct CandidateContext<'a> {
    pub relocations: RelocationContext<'a>,
    pub fde_indexes: &'a [Option<FdeIndex>],
    pub lsda_indexes: &'a [(FxHashMap<&'a [u8], SectionId>, bool)],
}

#[derive(Clone, Copy)]
pub struct RelocationContext<'a> {
    pub files: &'a [FileRef<'a>],
    pub resolution: &'a Resolution<'a>,
    pub candidate_ids: &'a CandidateIds,
    pub arch: Arch,
}

fn relocation_target(
    context: &RelocationContext<'_>,
    file: FileId,
    obj: &ObjectFile,
    rela: &Rela,
) -> Option<Target> {
    let symbol_index = SymbolId::from_u32(rela.sym()).index();
    let symbol = obj.symbols.get(symbol_index)?;
    let addend = rela.r_addend as u64;
    // Resolve to (file, section, st_value, is_section_symbol), or a stable
    // target identity. `is_section` decides whether a merge addend selects the
    // fragment (section symbol) or is an addressing artifact applied after a
    // named symbol.
    let section_target = if symbol_index < obj.first_global {
        match obj.sym_real_section(symbol_index) {
            Some(section) => Ok((
                InputSectionId::new(file, section),
                symbol.st_value,
                symbol.sym_type() == STT_SECTION,
            )),
            None => Err(Target::Absolute(symbol.st_value, addend)),
        }
    } else {
        let global = context.resolution.file_globals[file.index()][symbol_index - obj.first_global];
        match context.resolution.globals[global.index()].def {
            Definition::Section(reference) => {
                let defining_object = &context.files[reference.file.index()];
                let defining_symbol = &defining_object.symbols[reference.sym.index()];
                match defining_object.sym_real_section(reference.sym.index()) {
                    Some(section) => Ok((
                        InputSectionId::new(reference.file, section),
                        defining_symbol.st_value,
                        defining_symbol.sym_type() == STT_SECTION,
                    )),
                    None => Err(Target::Global(global.get(), addend)),
                }
            }
            _ => Err(Target::Global(global.get(), addend)),
        }
    };

    Some(match section_target {
        Ok((target, value, is_section)) => {
            let anchor = value.wrapping_add(addend);
            match context.candidate_ids.get(target) {
                Some(candidate) => Target::Cand(candidate, anchor),
                None => {
                    let section =
                        &context.files[target.file().index()].sections[target.section().index()];
                    if section.sh_flags & SHF_MERGE != 0 {
                        // Named symbol: fragment at st_value, addend is the
                        // addressing correction. Section symbol: addend
                        // selects the fragment.
                        let (fragment_offset, extra) = if is_section {
                            (value.wrapping_add(addend), 0)
                        } else {
                            (value, addend)
                        };
                        Target::Merge(target, fragment_offset, extra)
                    } else {
                        Target::Section(target, anchor)
                    }
                }
            }
        }
        Err(target) => target,
    })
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

fn hash_cfi_record(
    seed: &mut u64,
    bytes: &[u8],
    relas: &[Rela],
    arch: Arch,
    offset: u32,
    len: u32,
    is_fde: bool,
) {
    let start = offset as usize;
    let end = (start + len as usize).min(bytes.len());
    let mut position = start;
    let hash_range = |from: usize, to: usize, seed: &mut u64| {
        let from = from.min(to);
        if is_fde && from < start + 8 && to > start + 4 {
            // The self-relative CIE pointer is not part of fold identity.
            hash_bytes(seed, &bytes[from..to.min(start + 4).max(from)]);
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
        position = position.max(relocation_offset + field(arch, rela.rtype()).0);
    }
    hash_range(position, end, seed);
}

fn hash_cfi(obj: &ObjectFile, fdes: &[FdeRef], arch: Arch, seed: &mut u64) -> Option<()> {
    for fde in fdes {
        let bytes = obj.section_bytes(fde.eh_shndx.index()).ok()?;
        let relas = obj.relas_for(fde.eh_shndx.index()).ok()?;
        hash_cfi_record(
            seed,
            bytes,
            fde.relocations(relas, fde.off, fde.len),
            arch,
            fde.off,
            fde.len,
            true,
        );
        hash_cfi_record(
            seed,
            bytes,
            fde.relocations(relas, fde.cie_off, fde.cie_len),
            arch,
            fde.cie_off,
            fde.cie_len,
            false,
        );
    }
    Some(())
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
    let mut seed = h(0xB0_1D, 0);
    // Executable and data candidates land in different output sections and
    // must never share a class.
    seed = h(seed, section_header.sh_flags & SHF_EXECINSTR);
    let mut targets = Vec::new();
    for stream in [Some(input), lsda].into_iter().flatten() {
        hash_relocation_stream(relocations, file, obj, stream, &mut seed, &mut targets)?;
    }
    let fdes = context.fde_indexes[file.index()]
        .as_ref()?
        .get(input)
        .to_vec();
    hash_cfi(obj, &fdes, relocations.arch, &mut seed)?;
    // Bucket by static relocation identities too, so many equal instruction
    // streams calling distinct external symbols do not require pairwise scans.
    for target in &targets {
        seed = h(
            seed,
            match *target {
                Target::Cand(_, offset) => h(1, offset),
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

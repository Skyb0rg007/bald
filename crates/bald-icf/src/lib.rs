//! Identical code folding (--icf): fold executable sections whose machine
//! code AND relocation structure are identical, so different-named clones
//! (C++ template instantiations across TUs, most famously) share one copy.
//!
//! Classic partition refinement: an initial class from the
//! relocation-masked content plus relocation structure, then iterate each
//! class through the CLASSES of its relocation targets until a fixpoint —
//! two sections are foldable iff their bytes match and their references
//! are pairwise equivalent, recursively. Initial classes compare bytes,
//! relocation metadata and static targets exactly. Refinement only splits
//! those classes using exact target partition IDs; hashes only route comparisons.
//!
//! `safe` folds only sections proven address-insignificant by the
//! compiler's SHT_LLVM_ADDRSIG table (clang -faddrsig, the default);
//! objects without the table contribute no folds in safe mode — matching
//! lld. `all` folds everything identical and may legally change the
//! observable result of function-pointer equality comparisons; that is
//! the documented contract of the flag everywhere it exists.

use anyhow::{Context, Result};
use bald_elf::{
    Arch, R_AARCH64_ABS16, R_AARCH64_ABS64, R_AARCH64_PREL16, R_X86_64_64, R_X86_64_PC64,
    SHF_ALLOC, SHF_EXECINSTR, SHF_MERGE, SHF_STRINGS, SHF_TLS, SHF_WRITE, SHT_PROGBITS,
    STT_SECTION,
};
use bald_elf_abi::Rela;
use bald_input_types::{FileId, FileRef, InputSectionId, ObjectFile, SectionFold, SectionId};
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IcfMode {
    None,
    Safe,
    All,
}

pub type Folds = Vec<SectionFold>;

const SHT_LLVM_ADDRSIG: u32 = 0x6fff_4c03;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct CandidateId(u32);

impl CandidateId {
    #[inline(always)]
    const fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index <= u32::MAX as usize);
        Self(index as u32)
    }

    #[inline]
    const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<CandidateId>()];

/// Bytes a relocation writes at its site. The masked-content digest zeroes
/// exactly these; anything unknown masks 4 conservatively. Widths mirror
/// the per-arch apply so masking covers exactly the patched field.
fn reloc_width(arch: Arch, r_type: u32) -> usize {
    match arch {
        Arch::Aarch64 => match r_type {
            R_AARCH64_ABS64 => 8,
            R_AARCH64_ABS16 | R_AARCH64_PREL16 => 2,
            _ => 4, // every instruction relocation patches within one insn
        },
        _ => match r_type {
            R_X86_64_64 | R_X86_64_PC64 | 25 | 26 | 27 | 28 | 33 | 34 => 8,
            12 | 13 => 2,
            14 | 15 => 1,
            _ => 4,
        },
    }
}

fn h(mut x: u64, v: u64) -> u64 {
    x ^= v;
    x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^ (x >> 29)
}

/// A relocation's target, pre-resolved once. `Cand` targets participate in
/// refinement; the others never change across rounds. The relocation
/// addend is folded into the target (not the structure seed): a reference
/// into a merge section consumes it selecting a fragment, and two TUs'
/// references to the same string literal sit at unrelated offsets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    /// (candidate index, effective anchor = st_value + addend).
    Cand(CandidateId, u64),
    /// Exact non-candidate identities, never prehashed equality tokens.
    Absolute(u64, u64),
    Global(u32, u64),
    Section(InputSectionId, u64),
    /// Merge-section target: (file, shndx, fragment byte offset, extra
    /// addend). Compared/hashed by fragment CONTENT plus the extra addend.
    /// The fragment offset is the SYMBOL's st_value for a named symbol
    /// (the addend is then an addressing artifact carried separately) and
    /// st_value+addend for a section symbol (the addend selects the
    /// fragment) — mirroring the real merge-apply, so two clones
    /// referencing equal string literals in per-function str1.1 sections
    /// tokenize identically.
    Merge(InputSectionId, u64, u64),
}

struct Cand {
    section: InputSectionId,
    /// The function's associated .gcc_except_table section, when one
    /// exists. Byte-identical functions catching DIFFERENT types differ
    /// only here (the typeinfo lives in the LSDA, not the code) — folding
    /// across that difference silently rewrites catch behavior, so the
    /// LSDA is part of the identity: its bytes and relocation targets
    /// join the digest, the refinement, and the exact verify.
    lsda: Option<SectionId>,
    /// FDEs attributed to this section (usually one). Their CFI opcodes
    /// and CIE join the digest and the exact verify.
    fdes: Vec<FdeRef>,
    /// Masked-content + structure digest (round-0 class seed).
    seed: u64,
    /// One entry per relocation: the function's, then the LSDA's.
    targets: Vec<Target>,
}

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
        let v = bald_binary_read::read_uleb128(data, &mut pos).ok()?;
        if (v as usize) < obj.symbols.len()
            && let Some(x) = obj.sym_real_section(v as usize)
            && x.index() < sig.len()
        {
            sig[x.index()] = true;
        }
    }
    Some(sig)
}

/// One FDE attributed to a section, plus its CIE: byte ranges within the
/// file's .eh_frame section. Identical machine code can carry DIFFERENT
/// unwind rules (hand-written .cfi directives) — an exploit folding
/// correct code into a bad-CFI representative aborted on a legitimate
/// unwind — so the CFI opcodes join the fold identity.
#[derive(Clone, Copy)]
struct FdeRef {
    eh_shndx: SectionId,
    off: u32,
    len: u32,
    cie_off: u32,
    cie_len: u32,
}

/// Per-section FDE attribution for one file: walk each .eh_frame section
/// once, resolve every FDE's pc_begin relocation to its target section.
/// Files whose .eh_frame does not parse cleanly return None — their
/// sections are then ineligible (an FDE we cannot attribute could belong
/// to any of them).
fn fde_index(obj: &ObjectFile) -> Option<FxHashMap<SectionId, Vec<FdeRef>>> {
    let mut map: FxHashMap<SectionId, Vec<FdeRef>> = FxHashMap::default();
    for (ei, shdr) in obj.sections.iter().enumerate() {
        if shdr.sh_type != SHT_PROGBITS
            || shdr.sh_size == 0
            || obj.section_name(shdr) != b".eh_frame"
        {
            continue;
        }
        let bytes = obj.section_bytes(ei).ok()?;
        let relas = obj.relas_for(ei).ok()?;
        let mut cies: FxHashMap<u32, u32> = FxHashMap::default(); // off -> len
        for entry in bald_eh_frame_read::records(bytes) {
            let record = match entry.ok()? {
                bald_eh_frame_read::Entry::Terminator { .. } => break,
                bald_eh_frame_read::Entry::Record(record) => record,
            };
            if record.format() != bald_eh_frame_read::Format::Dwarf32 {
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
                map.entry(target).or_default().push(FdeRef {
                    eh_shndx: SectionId::from_usize_unchecked(ei),
                    off: pos_u32,
                    len: record_len,
                    cie_off,
                    cie_len,
                });
            }
        }
    }
    Some(map)
}

/// For a reference at byte `off` into a SHF_MERGE section: the enclosing
/// fragment's bytes and the intra-fragment delta. Merge dedup keys whole
/// fragments, so two references are output-equivalent iff fragment CONTENT
/// and delta both match — never by suffix (bald does not suffix-merge).
fn merge_fragment<'link>(
    obj: &ObjectFile<'link>,
    shndx: SectionId,
    off: u64,
) -> Option<(&'link [u8], u64)> {
    let shdr = obj.sections.get(shndx.index())?;
    let bytes = obj.section_bytes(shndx.index()).ok()?;
    let off = off as usize;
    if off >= bytes.len() {
        return None;
    }
    if shdr.sh_flags & SHF_STRINGS != 0 && shdr.sh_entsize <= 1 {
        // NUL-delimited fragments: start = after the previous NUL.
        let start = bytes[..off]
            .iter()
            .rposition(|&c| c == 0)
            .map_or(0, |p| p + 1);
        let end = start + bytes[start..].iter().position(|&c| c == 0)? + 1;
        Some((&bytes[start..end], (off - start) as u64))
    } else {
        let ent = shdr.sh_entsize.max(1) as usize;
        let start = off / ent * ent;
        Some((bytes.get(start..start + ent)?, (off - start) as u64))
    }
}

struct CandidateLocations {
    ids: FxHashMap<InputSectionId, CandidateId>,
    order: Vec<InputSectionId>,
}

fn collect_candidates(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    mode: IcfMode,
    keep_unique: &rustc_hash::FxHashSet<InputSectionId>,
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
                    // .init/.fini are FRAGMENTS the linker concatenates
                    // positionally — folding crtn.o's .fini epilogue into
                    // its .init epilogue (byte-identical!) was the first
                    // thing --icf tried on a real glibc link, and _dl_fini
                    // jumped into the void. SHF_MERGE data has its own
                    // fragment-level dedup and stays out.
                    let name = obj.section_name(s);
                    let text = (name == b".text" || name.starts_with(b".text."))
                        && s.sh_flags & SHF_EXECINSTR != 0;
                    let rodata = mode == IcfMode::All
                        && (name == b".rodata" || name.starts_with(b".rodata."))
                        && s.sh_flags & (SHF_EXECINSTR | SHF_MERGE | SHF_TLS) == 0;
                    (text || rodata)
                        && s.sh_type == SHT_PROGBITS
                        && s.sh_flags & SHF_ALLOC != 0
                        && s.sh_flags & SHF_WRITE == 0
                        && s.sh_size > 0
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
    let mut cand_id: FxHashMap<InputSectionId, CandidateId> = FxHashMap::default();
    let mut order: Vec<InputSectionId> = Vec::new();
    for (fi, secs) in per_file.iter().enumerate() {
        for &si in secs {
            let section = InputSectionId::new(FileId::from_usize_unchecked(fi), si);
            cand_id.insert(section, CandidateId::from_usize_unchecked(order.len()));
            order.push(section);
        }
    }
    CandidateLocations {
        ids: cand_id,
        order,
    }
}

/// Map `.gcc_except_table.<suffix>` sections back to their matching
/// `.text.<suffix>` candidate. A bare exception table makes a bare `.text`
/// unattributable and therefore ineligible for folding.
fn lsda_indexes<'link>(files: &[FileRef<'link>]) -> Vec<(FxHashMap<&'link [u8], SectionId>, bool)> {
    files
        .par_iter()
        .map(|obj| {
            let mut map: FxHashMap<&'link [u8], SectionId> = FxHashMap::default();
            let mut bare = false;
            for (si, section) in obj.sections.iter().enumerate() {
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

struct CandidateContext<'a> {
    relocations: RelocationContext<'a>,
    fde_indexes: &'a [Option<FxHashMap<SectionId, Vec<FdeRef>>>],
    lsda_indexes: &'a [(FxHashMap<&'a [u8], SectionId>, bool)],
}

#[derive(Clone, Copy)]
struct RelocationContext<'a> {
    files: &'a [FileRef<'a>],
    resolution: &'a Resolution<'a>,
    candidate_ids: &'a FxHashMap<InputSectionId, CandidateId>,
    arch: Arch,
}

fn relocation_target(
    context: &RelocationContext<'_>,
    file: FileId,
    obj: &ObjectFile,
    rela: &Rela,
) -> Option<Target> {
    let symbol_index = bald_input_types::SymbolId::from_u32(rela.sym()).index();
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
            match context.candidate_ids.get(&target) {
                Some(&candidate) => Target::Cand(candidate, anchor),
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
        for &byte in &bytes[position.min(end)..end] {
            *seed = h(*seed, byte as u64);
        }
        position = offset + reloc_width(context.arch, rela.rtype());
        *seed = h(*seed, rela.r_offset);
        *seed = h(*seed, rela.rtype() as u64);
        targets.push(relocation_target(context, file, obj, rela)?);
    }
    for &byte in &bytes[position.min(bytes.len())..] {
        *seed = h(*seed, byte as u64);
    }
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
    let hash_bytes = |from: usize, to: usize, seed: &mut u64| {
        for (index, &byte) in bytes.iter().enumerate().take(to).skip(from.min(to)) {
            // The FDE's CIE back-pointer is self-relative and
            // position-dependent.
            if !(is_fde && index >= start + 4 && index < start + 8) {
                *seed = h(*seed, byte as u64);
            }
        }
    };
    for rela in relas {
        let relocation_offset = rela.r_offset as usize;
        if relocation_offset < start || relocation_offset >= end {
            continue;
        }
        hash_bytes(position, relocation_offset, seed);
        *seed = h(*seed, (relocation_offset - start) as u64);
        *seed = h(*seed, rela.rtype() as u64);
        position = relocation_offset + reloc_width(arch, rela.rtype());
    }
    hash_bytes(position, end, seed);
}

fn hash_cfi(obj: &ObjectFile, fdes: &[FdeRef], arch: Arch, seed: &mut u64) -> Option<()> {
    for fde in fdes {
        let bytes = obj.section_bytes(fde.eh_shndx.index()).ok()?;
        let relas = obj.relas_for(fde.eh_shndx.index()).ok()?;
        hash_cfi_record(seed, bytes, relas, arch, fde.off, fde.len, true);
        hash_cfi_record(seed, bytes, relas, arch, fde.cie_off, fde.cie_len, false);
    }
    Some(())
}

fn build_candidate(context: &CandidateContext<'_>, section: InputSectionId) -> Option<Cand> {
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
        .get(&input)
        .cloned()
        .unwrap_or_default();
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
                        Some((bytes, delta)) => bytes
                            .iter()
                            .fold(h(h(5, delta), extra), |hash, &byte| h(hash, byte as u64)),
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

fn refine_classes(files: &[FileRef], candidates: &[Option<Cand>], arch: Arch) -> Vec<u32> {
    // First compare actual bytes, relocation metadata and stable targets.
    // Candidate references start in one coarse class and are split below.
    let coarse = vec![0; candidates.len()];
    let (initial, _) = bald_icf_partition::partition(
        candidates.len(),
        |i| candidates[i].as_ref().map_or(0, |c| c.seed),
        |a, b| {
            a == b
                || match (&candidates[a], &candidates[b]) {
                    (Some(a), Some(b)) => candidates_equal(files, &coarse, arch, a, b),
                    _ => false,
                }
        },
    );
    bald_icf_partition::refine_classes(
        initial,
        |i| {
            candidates[i]
                .iter()
                .flat_map(|c| c.targets.iter())
                .filter_map(|t| {
                    if let Target::Cand(id, _) = t {
                        Some(id.index())
                    } else {
                        None
                    }
                })
        },
        |i, classes| {
            candidates[i].iter().flat_map(|c| c.targets.iter()).fold(
                classes[i] as u64,
                |hash, target| match target {
                    Target::Cand(id, _) => h(hash, classes[id.index()] as u64),
                    _ => hash,
                },
            )
        },
        |a, b, classes| match (&candidates[a], &candidates[b]) {
            (Some(a), Some(b)) => a.targets.iter().zip(&b.targets).all(|(a, b)| {
                match (a, b) {
                    (Target::Cand(a, _), Target::Cand(b, _)) => {
                        classes[a.index()] == classes[b.index()]
                    }
                    _ => true, // Exact static identity was established by the initial partition.
                }
            }),
            _ => a == b,
        },
    )
}

fn streams_equal(
    left: &ObjectFile,
    left_section: SectionId,
    right: &ObjectFile,
    right_section: SectionId,
    arch: Arch,
) -> bool {
    let (left_bytes, right_bytes) = match (
        left.section_bytes(left_section.index()),
        right.section_bytes(right_section.index()),
    ) {
        (Ok(left), Ok(right)) => (left, right),
        _ => return false,
    };
    let (left_relas, right_relas) = match (
        left.relas_for(left_section.index()),
        right.relas_for(right_section.index()),
    ) {
        (Ok(left), Ok(right)) => (left, right),
        _ => return false,
    };
    if left_bytes.len() != right_bytes.len() || left_relas.len() != right_relas.len() {
        return false;
    }
    let mut position = 0usize;
    for (left_rela, right_rela) in left_relas.iter().zip(right_relas) {
        if left_rela.r_offset != right_rela.r_offset || left_rela.rtype() != right_rela.rtype() {
            return false;
        }
        let offset = left_rela.r_offset as usize;
        if left_bytes.get(position..offset.min(left_bytes.len()))
            != right_bytes.get(position..offset.min(right_bytes.len()))
        {
            return false;
        }
        position = offset + reloc_width(arch, left_rela.rtype());
    }
    left_bytes.get(position.min(left_bytes.len())..)
        == right_bytes.get(position.min(right_bytes.len())..)
}

fn masked_cfi_record(
    obj: &ObjectFile,
    fde: &FdeRef,
    offset: u32,
    len: u32,
    is_fde: bool,
    arch: Arch,
) -> Option<Vec<u8>> {
    let bytes = obj.section_bytes(fde.eh_shndx.index()).ok()?;
    let relas = obj.relas_for(fde.eh_shndx.index()).ok()?;
    let start = offset as usize;
    let end = (start + len as usize).min(bytes.len());
    let mut masked = Vec::new();
    let mut position = start;
    let push_bytes = |from: usize, to: usize, masked: &mut Vec<u8>| {
        for (index, &byte) in bytes.iter().enumerate().take(to).skip(from.min(to)) {
            if !(is_fde && index >= start + 4 && index < start + 8) {
                masked.push(byte);
            }
        }
    };
    for rela in relas {
        let relocation_offset = rela.r_offset as usize;
        if relocation_offset < start || relocation_offset >= end {
            continue;
        }
        push_bytes(position, relocation_offset, &mut masked);
        masked.extend_from_slice(&(relocation_offset - start).to_le_bytes());
        masked.push(rela.rtype() as u8);
        position = relocation_offset + reloc_width(arch, rela.rtype());
    }
    push_bytes(position, end, &mut masked);
    Some(masked)
}

fn targets_equal(files: &[FileRef], classes: &[u32], left: &Target, right: &Target) -> bool {
    match (left, right) {
        (Target::Absolute(a, x), Target::Absolute(b, y)) => a == b && x == y,
        (Target::Global(a, x), Target::Global(b, y)) => a == b && x == y,
        (Target::Section(a, x), Target::Section(b, y)) => a == b && x == y,
        (Target::Cand(left, left_offset), Target::Cand(right, right_offset)) => {
            classes[left.index()] == classes[right.index()] && left_offset == right_offset
        }
        (
            Target::Merge(left_section, left_offset, left_extra),
            Target::Merge(right_section, right_offset, right_extra),
        ) => {
            left_extra == right_extra
                && match (
                    merge_fragment(
                        files[left_section.file().index()],
                        left_section.section(),
                        *left_offset,
                    ),
                    merge_fragment(
                        files[right_section.file().index()],
                        right_section.section(),
                        *right_offset,
                    ),
                ) {
                    (Some((left, left_delta)), Some((right, right_delta))) => {
                        left == right && left_delta == right_delta
                    }
                    (None, None) => left_section == right_section && left_offset == right_offset,
                    _ => false,
                }
        }
        _ => false,
    }
}

fn candidates_equal(
    files: &[FileRef],
    classes: &[u32],
    arch: Arch,
    left: &Cand,
    right: &Cand,
) -> bool {
    let left_object = &files[left.section.file().index()];
    let right_object = &files[right.section.file().index()];
    let left_section = &left_object.sections[left.section.section().index()];
    let right_section = &right_object.sections[right.section.section().index()];
    if left_section.sh_size != right_section.sh_size
        || left_section.sh_addralign != right_section.sh_addralign
        || (left_section.sh_flags ^ right_section.sh_flags) & SHF_EXECINSTR != 0
        || left.targets.len() != right.targets.len()
        || left.lsda.is_some() != right.lsda.is_some()
    {
        return false;
    }
    if !streams_equal(
        left_object,
        left.section.section(),
        right_object,
        right.section.section(),
        arch,
    ) {
        return false;
    }
    if let (Some(left_lsda), Some(right_lsda)) = (left.lsda, right.lsda)
        && !streams_equal(left_object, left_lsda, right_object, right_lsda, arch)
    {
        return false;
    }
    if left.fdes.len() != right.fdes.len() {
        return false;
    }
    for (left_fde, right_fde) in left.fdes.iter().zip(&right.fdes) {
        let left_record = masked_cfi_record(
            left_object,
            left_fde,
            left_fde.off,
            left_fde.len,
            true,
            arch,
        );
        let right_record = masked_cfi_record(
            right_object,
            right_fde,
            right_fde.off,
            right_fde.len,
            true,
            arch,
        );
        let left_cie = masked_cfi_record(
            left_object,
            left_fde,
            left_fde.cie_off,
            left_fde.cie_len,
            false,
            arch,
        );
        let right_cie = masked_cfi_record(
            right_object,
            right_fde,
            right_fde.cie_off,
            right_fde.cie_len,
            false,
            arch,
        );
        if left_record.is_none()
            || left_record != right_record
            || left_cie.is_none()
            || left_cie != right_cie
        {
            return false;
        }
    }
    left.targets
        .iter()
        .zip(&right.targets)
        .all(|(left, right)| targets_equal(files, classes, left, right))
}

pub fn compute(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    resolution: &Resolution,
    mode: IcfMode,
    arch: Arch,
    // --keep-unique: sections that must keep their own address, whatever
    // they are identical to.
    keep_unique: &rustc_hash::FxHashSet<InputSectionId>,
) -> Result<Folds> {
    if mode == IcfMode::None {
        return Ok(Vec::new());
    }
    let candidate_bound = files
        .iter()
        .try_fold(0usize, |total, file| total.checked_add(file.sections.len()));
    let candidate_bound = candidate_bound.context("ICF candidate bound overflows usize")?;
    validate_candidate_capacity(candidate_bound)?;
    let locations = collect_candidates(files, discarded, mode, keep_unique);
    if locations.order.len() < 2 {
        return Ok(Vec::new());
    }
    // ".gcc_except_table.<suffix>" per file, keyed by suffix; the bare
    // ".gcc_except_table" (no -ffunction-sections) is unattributable, so
    // its presence makes the file's monolithic ".text" ineligible.
    let fde_indexes: Vec<Option<FxHashMap<SectionId, Vec<FdeRef>>>> =
        files.par_iter().map(|obj| fde_index(obj)).collect();
    let lsda_indexes = lsda_indexes(files);
    let context = CandidateContext {
        relocations: RelocationContext {
            files,
            resolution,
            candidate_ids: &locations.ids,
            arch,
        },
        fde_indexes: &fde_indexes,
        lsda_indexes: &lsda_indexes,
    };
    let candidates: Vec<Option<Cand>> = locations
        .order
        .par_iter()
        .map(|&section| build_candidate(&context, section))
        .collect();
    let classes = refine_classes(files, &candidates, arch);
    Ok(classes
        .iter()
        .enumerate()
        .filter(|&(i, &representative)| i != representative as usize)
        .map(|(i, &representative)| {
            SectionFold::new(locations.order[i], locations.order[representative as usize])
        })
        .collect())
}

#[inline]
fn validate_candidate_capacity(count: usize) -> Result<()> {
    u32::try_from(count).context("ICF candidate count exceeds u32")?;
    Ok(())
}

#[cfg(test)]
mod capacity_tests {
    use super::validate_candidate_capacity;

    #[test]
    fn stable_target_hash_collisions_do_not_mean_equal_targets() {
        use super::{Target, h, targets_equal};
        let a = 17;
        let b = 29;
        let addend = h(2, a) ^ h(2, b);
        // These exact identities collided under the previous Stable(u64) encoding.
        assert_eq!(h(h(2, a), 0), h(h(2, b), addend));
        assert!(!targets_equal(
            &[],
            &[],
            &Target::Absolute(a, 0),
            &Target::Absolute(b, addend)
        ));
        assert!(targets_equal(
            &[],
            &[],
            &Target::Absolute(a, 0),
            &Target::Absolute(a, 0)
        ));
    }

    #[test]
    fn candidate_limit_is_fallible() {
        validate_candidate_capacity(u32::MAX as usize).unwrap();
        assert!(validate_candidate_capacity(u32::MAX as usize + 1).is_err());
    }
}

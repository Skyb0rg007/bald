use bald_elf_abi::Rela;
use bald_elf_types::SHF_STRINGS;
use bald_input_types::{InputSectionId, ObjectFile, SectionFold, SectionId};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IcfMode {
    None,
    Safe,
    All,
}

pub type Folds = Vec<SectionFold>;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CandidateId(u32);

impl CandidateId {
    #[inline(always)]
    pub const fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index <= u32::MAX as usize);
        Self(index as u32)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<CandidateId>()];

pub fn h(mut x: u64, v: u64) -> u64 {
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
pub enum Target {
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
    /// An unwind record's reference into the candidate's own LSDA, by
    /// offset: each function's `.gcc_except_table.<suffix>` is a distinct
    /// section, whose contents join the identity separately.
    Lsda(u64),
}

pub struct Cand {
    pub section: InputSectionId,
    /// The function's associated .gcc_except_table section, when one
    /// exists. Byte-identical functions catching DIFFERENT types differ
    /// only here (the typeinfo lives in the LSDA, not the code) — folding
    /// across that difference silently rewrites catch behavior, so the
    /// LSDA is part of the identity: its bytes and relocation targets
    /// join the digest, the refinement, and the exact verify.
    pub lsda: Option<SectionId>,
    /// FDEs attributed to this section (usually one). Their CFI opcodes
    /// and CIE join the digest and the exact verify.
    pub fdes: Vec<FdeRef>,
    /// Masked-content + structure digest (round-0 class seed).
    pub seed: u64,
    /// One entry per relocation: the function's, then each FDE's and its
    /// CIE's but pc_begin (the LSDA pointer, the personality), then the
    /// LSDA's.
    pub targets: Vec<Target>,
}

/// One FDE attributed to a section, plus its CIE: byte ranges within the
/// file's .eh_frame section. Identical machine code can carry DIFFERENT
/// unwind rules (hand-written .cfi directives) — an exploit folding
/// correct code into a bad-CFI representative aborted on a legitimate
/// unwind — so the CFI opcodes join the fold identity.
#[derive(Clone, Copy)]
pub struct FdeRef {
    pub eh_shndx: SectionId,
    pub off: u32,
    pub len: u32,
    pub cie_off: u32,
    pub cie_len: u32,
    /// Checked once for the whole unwind section, not once per record.
    pub relocations_sorted: bool,
    /// The FDE's and the CIE's relocations as (first index, count) in a
    /// sorted section's table, found once instead of on every comparison.
    pub fde_relas: (u32, u32),
    pub cie_relas: (u32, u32),
}

impl FdeRef {
    /// Narrow a sorted section's relocations to this record. Unsorted sections
    /// retain the full scan and the caller's existing offset filter.
    pub fn relocations<'a>(&self, relas: &'a [Rela], offset: u32, len: u32) -> &'a [Rela] {
        if !self.relocations_sorted {
            return relas;
        }
        let (first, count) = Self::range(relas, offset, len);
        &relas[first as usize..(first + count) as usize]
    }

    /// The (first index, count) of a sorted table's relocations inside
    /// `offset..offset + len`.
    pub fn range(relas: &[Rela], offset: u32, len: u32) -> (u32, u32) {
        let start = u64::from(offset);
        let end = start + u64::from(len);
        let first = relas.partition_point(|rela| rela.r_offset < start);
        let last = relas.partition_point(|rela| rela.r_offset < end);
        (first as u32, (last - first) as u32)
    }

    /// The FDE's (or, with `cie`, its CIE's) relocations, from the stored
    /// range; the whole table when it is not sorted.
    pub fn record_relocations<'a>(&self, relas: &'a [Rela], cie: bool) -> &'a [Rela] {
        if !self.relocations_sorted {
            return relas;
        }
        let (first, count) = if cie { self.cie_relas } else { self.fde_relas };
        relas
            .get(first as usize..(first + count) as usize)
            .unwrap_or_default()
    }
}

/// The end of an FDE's bytes for fold identity: trailing zero bytes are
/// `DW_CFA_nop` padding, which assemblers add to align the next record (LLVM
/// pads a section's last FDE to 8 bytes), so FDEs for identical functions can
/// differ in them alone. Never below `floor`, the end of the record's fixed
/// and relocated fields.
pub fn fde_identity_end(bytes: &[u8], floor: usize, end: usize) -> usize {
    let end = end.min(bytes.len());
    let floor = floor.min(end);
    floor
        + bytes[floor..end]
            .iter()
            .rposition(|&byte| byte != 0)
            .map_or(0, |last| last + 1)
}

/// For a reference at byte `off` into a SHF_MERGE section: the enclosing
/// fragment's bytes and the intra-fragment delta. Merge dedup keys whole
/// fragments, so two references are output-equivalent iff fragment CONTENT
/// and delta both match — never by suffix (bald does not suffix-merge).
/// The caller must have classified the target with layout's merge eligibility.
pub fn merge_fragment<'link>(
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
        let start = memchr::memrchr(0, &bytes[..off]).map_or(0, |p| p + 1);
        let end = off + memchr::memchr(0, &bytes[off..])? + 1;
        Some((&bytes[start..end], (off - start) as u64))
    } else {
        let ent = shdr.sh_entsize.max(1) as usize;
        let start = off / ent * ent;
        Some((bytes.get(start..start + ent)?, (off - start) as u64))
    }
}

#[cfg(test)]
mod relocation_range_tests {
    use super::*;
    #[test]
    fn record_relocation_ranges_include_duplicates_and_keep_unsorted_fallback() {
        let relas: Vec<_> = [1, 4, 4, 7, 8, 20]
            .into_iter()
            .map(|r_offset| Rela {
                r_offset,
                r_info: 0,
                r_addend: 0,
            })
            .collect();
        let mut fde = FdeRef {
            eh_shndx: SectionId::from_usize_unchecked(0),
            off: 4,
            len: 4,
            cie_off: 0,
            cie_len: 0,
            relocations_sorted: true,
            fde_relas: FdeRef::range(&relas, 4, 4),
            cie_relas: (0, 0),
        };
        let offsets = |slice: &[Rela]| slice.iter().map(|r| r.r_offset).collect::<Vec<_>>();
        assert_eq!(offsets(fde.relocations(&relas, 4, 4)), [4, 4, 7]);
        assert_eq!(offsets(fde.record_relocations(&relas, false)), [4, 4, 7]);
        assert!(fde.relocations(&relas, 4, 0).is_empty());
        assert!(fde.relocations(&relas, 21, 4).is_empty());
        fde.relocations_sorted = false;
        assert_eq!(fde.relocations(&relas, 4, 4).len(), relas.len());
    }
}

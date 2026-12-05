//! Per-section facts an object parse records: name lengths, classes,
//! placement hints and the object-wide flags they imply. One huge object (a
//! Rust fat-LTO crate) has tens of thousands of sections, so both passes run
//! in chunks across threads; chunks combine in section order.

use anyhow::Result;
use bald_elf_abi::Shdr;
use bald_elf_types::{SHF_ALLOC, SHF_LINK_ORDER, SHF_MERGE, SHT_CREL, SHT_GROUP, SHT_LLVM_ADDRSIG, SHT_NULL};
use bald_elf_types::{SHT_RELA, SHT_STRTAB, SHT_SYMTAB};
use bald_error::implementation::message as msg;
use bald_input_name::c_str;
use bald_input_policy::SectionHinter;
use bald_input_relocations::RelaTables;
use bald_input_relocations::lazy::LazyRelocations;
use bald_input_types::SectionNameLength;
use bald_section_class::SectionClass;
use bald_section_class::features::NameFlags;
use rayon::iter::{IndexedParallelIterator, IntoParallelIterator, ParallelIterator};
use rayon::slice::ParallelSliceMut;

/// Objects with at least this many sections are classified in chunks.
const PARALLEL_SECTIONS: usize = 8192;

fn chunk_len(sections: usize) -> Option<usize> {
    let threads = rayon::current_num_threads();
    (sections >= PARALLEL_SECTIONS && threads > 1).then(|| sections.div_ceil(threads * 4).max(1024))
}

/// Section types whose names are read only on demand, so their length is
/// not measured.
pub fn section_name_is_lazy(sh_type: u32) -> bool {
    matches!(sh_type, SHT_NULL | SHT_SYMTAB | SHT_STRTAB | SHT_RELA | SHT_CREL | SHT_GROUP | SHT_LLVM_ADDRSIG)
}

/// Each section's name length, or `LAZY` for sections whose names are read
/// only on demand.
pub fn name_lengths(sections: &[Shdr], shstrtab: &[u8], lengths: &mut [SectionNameLength]) {
    let fill = |headers: &[Shdr], lengths: &mut [SectionNameLength]| {
        for (length, shdr) in lengths.iter_mut().zip(headers) {
            *length = if section_name_is_lazy(shdr.sh_type) {
                SectionNameLength::LAZY
            } else {
                SectionNameLength::from_validated_length(c_str(shstrtab, shdr.sh_name).len())
            };
        }
    };
    match chunk_len(sections.len()) {
        Some(per) => {
            lengths.par_chunks_mut(per).enumerate().for_each(|(chunk, lengths)| fill(&sections[chunk * per..], lengths))
        }
        None => fill(sections, lengths),
    }
}

/// What classification needs to know about the object.
#[derive(Clone, Copy)]
pub struct Inputs<'a> {
    pub name: &'a str,
    pub sections: &'a [Shdr],
    pub shstrtab: &'a [u8],
    pub lengths: &'a [SectionNameLength],
    pub e_machine: u16,
    pub lld: bool,
    pub gc_names: bool,
    pub hinter: Option<&'a (bool, SectionHinter)>,
    pub relas: RelaTables<'a>,
    pub lazy_relas: &'a [LazyRelocations<'a>],
}

/// The object-wide facts classification gathers.
#[derive(Default)]
pub struct Summary {
    /// Name facts to OR into the object's flags.
    pub name_flags: NameFlags,
    pub may_have_link_order: bool,
    pub unknown_alloc_type: bool,
    pub link_order_sections: Vec<u32>,
    pub copied_bytes: u64,
    pub merge_bytes: u64,
}

/// Classify every section into `classes` and, with a hinter, its placement
/// hint into `hints` (empty otherwise). The first invalid section in order
/// is the error.
pub fn classify(inputs: Inputs<'_>, classes: &mut [SectionClass], hints: &mut [u32]) -> Result<Summary> {
    let Some(per) = chunk_len(classes.len()) else {
        return classify_range(inputs, 0, classes, hints);
    };
    let mut hint_chunks = hints.chunks_mut(per);
    let jobs: Vec<_> =
        classes.chunks_mut(per).map(|classes| (classes, hint_chunks.next().unwrap_or(&mut []))).collect();
    let parts: Vec<Result<Summary>> = jobs
        .into_par_iter()
        .enumerate()
        .map(|(chunk, (classes, hints))| classify_range(inputs, chunk * per, classes, hints))
        .collect();
    let mut summary = Summary::default();
    for part in parts {
        let part = part?;
        summary.name_flags = summary.name_flags.union(part.name_flags);
        summary.may_have_link_order |= part.may_have_link_order;
        summary.unknown_alloc_type |= part.unknown_alloc_type;
        summary.link_order_sections.extend_from_slice(&part.link_order_sections);
        summary.copied_bytes = summary.copied_bytes.saturating_add(part.copied_bytes);
        summary.merge_bytes = summary.merge_bytes.saturating_add(part.merge_bytes);
    }
    Ok(summary)
}

fn classify_range(
    inputs: Inputs<'_>,
    first: usize,
    classes: &mut [SectionClass],
    hints: &mut [u32],
) -> Result<Summary> {
    let Inputs { name, sections, shstrtab, lengths, .. } = inputs;
    let mut summary = Summary::default();
    for (offset, class) in classes.iter_mut().enumerate() {
        let index = first + offset;
        let (shdr, length) = (&sections[index], lengths[index]);
        if shdr.sh_flags & SHF_ALLOC == 0
            && (!inputs.relas.get(index).is_empty()
                || inputs.lazy_relas.binary_search_by_key(&(index as u32), |table| table.target).is_ok())
        {
            summary.name_flags.note_gc_metadata(c_str(shstrtab, shdr.sh_name), shdr.sh_type);
        }
        let name_at = shstrtab.get(shdr.sh_name as usize..).unwrap_or(&[]);
        summary.name_flags.note_ctf(length.get() == Some(4) && name_at.starts_with(b".ctf\0"));
        *class = SectionClass::of(shdr);
        if let Some((keep_text_prefix, hinter)) = inputs.hinter
            && class.named()
            && let Some(len) = length.get()
            && let Some(section) = name_at.get(..len)
        {
            hints[offset] = hinter(shdr, section, inputs.e_machine, name, *keep_text_prefix);
        }
        if shdr.sh_flags & SHF_LINK_ORDER != 0 {
            summary.may_have_link_order = true;
            summary.link_order_sections.push(index as u32);
        }
        summary.unknown_alloc_type |= bald_section_class::unknown_input_type(shdr.sh_type, shdr.sh_flags, inputs.lld);
        if inputs.lld && shdr.sh_flags & SHF_LINK_ORDER != 0 && shdr.sh_link as usize >= sections.len() {
            return Err(msg(format!("{name}: SHF_LINK_ORDER section has invalid sh_link {}", { shdr.sh_link })));
        }
        if inputs.gc_names && class.gc_candidate(shdr) {
            let start = shdr.sh_name as usize;
            let section = length
                .get()
                .and_then(|len| shstrtab.get(start..start.checked_add(len)?))
                .unwrap_or_else(|| c_str(shstrtab, shdr.sh_name));
            *class = class.with_gc_name(section, shdr);
        }
        if class.copied() {
            summary.copied_bytes = summary.copied_bytes.saturating_add(shdr.sh_size);
            if shdr.sh_flags & SHF_MERGE != 0 {
                summary.merge_bytes = summary.merge_bytes.saturating_add(shdr.sh_size);
            }
        }
    }
    Ok(summary)
}

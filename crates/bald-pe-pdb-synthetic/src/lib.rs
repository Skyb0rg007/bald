//! What a full link's PDB records of the image's linker-made parts, as
//! lld-link records them: the `<dll>` and `Import:<dll>` modules of import
//! thunks, a `* Linker *` contribution per linker-made chunk, and the
//! `S_COFFGROUP`s of each output section's input section groups.
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA;
use bald_pdb_model::{CoffGroup, Contribution, ImportModule, ImportThunk};
use bald_pe_pdb_chunks::{Chunk, Image};
use bald_pe_write_prepare::Prepared;
use bstr::BString;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Synthetic {
    pub imports: Vec<ImportModule>,
    /// The linker module's contributions (module 0: the writer sets it).
    pub contributions: Vec<Contribution>,
    pub groups: Vec<CoffGroup>,
}

pub struct Inputs<'a> {
    pub objects: &'a [CoffObject<'a>],
    pub prepared: &'a Prepared<'a>,
    /// The short imports, in the order extraction selected them.
    pub imports: &'a [ShortImport],
    /// Each import thunk's RVA, by its name.
    pub thunks: &'a FxHashMap<BString, u64>,
    pub image: &'a [u8],
    pub section_numbers: &'a [u16],
    /// The objects' contributions: a table an input provides is not the
    /// linker's.
    pub inputs: &'a [Contribution],
    /// An import library's path as the PDB names it.
    pub library: &'a dyn Fn(&str) -> String,
    /// lld-link writes no `S_COFFGROUP`s for MinGW.
    pub groups: bool,
}

/// lld-link's import thunk: `jmp [slot]`, or ARM64's three instructions.
pub fn thunk_size(arm64: bool) -> u16 {
    if arm64 { 12 } else { 6 }
}

pub fn synthetic(inputs: &Inputs<'_>) -> Synthetic {
    let mut out = Synthetic {
        imports: Vec::new(),
        contributions: Vec::new(),
        groups: Vec::new(),
    };
    let Some(image) = Image::parse(&inputs.image) else {
        return out;
    };
    let prepared = inputs.prepared;
    let size = thunk_size(prepared.arm64);
    // One `Import:<dll>` module per DLL, each with its thunks, in the order
    // lld-link loads their import members: libraries in link order, each's
    // members in archive order.
    let mut seen = FxHashSet::default();
    let mut thunks: Vec<(u64, &ShortImport)> = inputs
        .imports
        .iter()
        .filter(|import| seen.insert(import.name.as_slice()))
        .filter_map(|import| Some((*inputs.thunks.get(&import.name)?, import)))
        .collect();
    thunks.sort_by_key(|&(rva, import)| (import.member, rva));
    let mut by_dll: FxHashMap<Vec<u8>, usize> = FxHashMap::default();
    for (rva, import) in thunks {
        let Some((section, offset, characteristics)) = image.place(rva) else {
            continue;
        };
        let index = *by_dll
            .entry(import.dll.to_ascii_lowercase())
            .or_insert_with(|| {
                out.imports.push(ImportModule {
                    dll: import.dll.to_string(),
                    library: (inputs.library)(&import.library),
                    thunks: Vec::new(),
                    characteristics,
                });
                out.imports.len() - 1
            });
        out.imports[index].thunks.push(ImportThunk {
            name: import.name.as_slice().to_vec(),
            section,
            offset,
            size,
        });
    }
    let mut chunks: Vec<Chunk> = inputs
        .thunks
        .values()
        .map(|&rva| Chunk::new(rva, u64::from(size)))
        .collect();
    let rva = |out: bald_pe_write_types::OutputSectionId| prepared.outsecs[out.index()].rva;
    if let Some(layout) = prepared.delay_layout {
        let code = prepared.delay_plan.code_chunks();
        let text = rva(layout.text) + layout.text_off;
        let pdata = rva(layout.pdata) + layout.pdata_off;
        chunks.extend(
            code.text
                .iter()
                .map(|&(at, len)| Chunk::new(text + at, len)),
        );
        chunks.extend(
            code.pdata
                .iter()
                .map(|&(at, len)| Chunk::new(pdata + at, len)),
        );
        let unwind = prepared.delay_plan.unwind_size();
        if unwind != 0 {
            chunks.push(Chunk::new(rva(layout.xdata) + layout.xdata_off, unwind));
        }
    }
    let mut range_thunks: Vec<u64> = prepared
        .arm64_range_thunks
        .values()
        .map(|thunk| rva(thunk.out) + thunk.off)
        .collect();
    range_thunks.sort_unstable();
    range_thunks.dedup();
    chunks.extend(range_thunks.into_iter().map(|at| Chunk::new(at, 12)));
    // MinGW's constructor and destructor lists' head and terminator, and
    // the common symbols, are lld-link's own chunks (in lld-link's MinGW
    // mode too); the commons join the `.bss` group.
    let width = if prepared.i386 { 4 } else { 8 };
    for out in [prepared.ctor_list_out, prepared.dtor_list_out]
        .into_iter()
        .flatten()
    {
        let section = &prepared.outsecs[out.index()];
        let used = (prepared.reserves.get(out.index()))
            .filter(|reserve| reserve.1 != 0)
            .map_or(prepared.original_size(out), |reserve| reserve.0);
        if used >= 2 * width {
            chunks.push(Chunk::new(section.rva, width));
            chunks.push(Chunk::new(section.rva + used - width, width));
        }
    }
    if let Some(out) = prepared.common_out {
        chunks.extend(prepared.common_spans.iter().map(|&(offset, size)| Chunk {
            group: Some(b".bss"),
            ..Chunk::new(rva(out) + offset, size)
        }));
    }
    if let Some((out, offset, len)) = prepared.runtime_pseudo_reloc
        && len != 0
    {
        chunks.push(Chunk::new(rva(out) + offset, len));
    }
    // A table an input provides (a MinGW import library's `.idata$N`) is
    // that input's.
    let mut taken: FxHashMap<u16, Vec<(u32, u32)>> = FxHashMap::default();
    for c in inputs.inputs {
        taken
            .entry(c.section)
            .or_default()
            .push((c.offset, c.offset.saturating_add(c.size)));
    }
    for ranges in taken.values_mut() {
        ranges.sort_unstable();
    }
    let free = |chunk: &Chunk| {
        let Some((section, offset, _)) = image.place(chunk.rva) else {
            return false;
        };
        let end = offset.saturating_add(chunk.size as u32);
        taken.get(&section).is_none_or(|ranges| {
            let before = ranges.partition_point(|&(start, _)| start < end);
            before == 0 || ranges[before - 1].1 <= offset
        })
    };
    chunks.extend(image.chunks().into_iter().filter(free));
    chunks.sort_unstable();
    chunks.dedup();
    out.contributions = bald_pe_pdb_chunks::contributions(&image, &chunks, 0);
    if inputs.groups {
        out.groups = groups(inputs, &image, &chunks);
    }
    out
}

/// Spans by (section, name, characteristics).
type Spans<'a> = FxHashMap<(u16, &'a [u8], u32), (u32, u32)>;

fn merge<'a>(mut a: Spans<'a>, b: Spans<'a>) -> Spans<'a> {
    for (key, (start, end)) in b {
        a.entry(key)
            .and_modify(|span| *span = (span.0.min(start), span.1.max(end)))
            .or_insert((start, end));
    }
    a
}

/// The input sections' groups and the import table's.
fn groups(inputs: &Inputs<'_>, image: &Image<'_>, chunks: &[Chunk]) -> Vec<CoffGroup> {
    let prepared = inputs.prepared;
    let spans = inputs
        .objects
        .par_iter()
        .zip(&prepared.placements)
        .map(|(object, placements)| {
            let mut spans = Spans::default();
            for (si, (header, placement)) in object.sections.iter().zip(placements).enumerate() {
                if placement.dropped || placement.folded {
                    continue;
                }
                let section = inputs.section_numbers[placement.out.index()];
                let name = object.section_name_at(si);
                // Debug and directive sections are no image contributions.
                if section == 0
                    || name.starts_with(b".debug$")
                    || header.characteristics & 0xa00 != 0
                {
                    continue;
                }
                let size = if header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                    header.size_of_raw_data.max(header.virtual_size)
                } else {
                    header.size_of_raw_data
                };
                let (Ok(start), characteristics) =
                    (u32::try_from(placement.off), header.characteristics)
                else {
                    continue;
                };
                let end = start.saturating_add(size);
                let characteristics = characteristics & 0xfe00_00e0;
                spans
                    .entry((section, name, characteristics))
                    .and_modify(|span| *span = (span.0.min(start), span.1.max(end)))
                    .or_insert((start, end));
            }
            spans
        })
        .reduce(Spans::default, merge);
    let tables = chunks.iter().filter_map(|chunk| {
        let (section, offset, characteristics) = image.place(chunk.rva)?;
        Some((
            section,
            chunk.group?,
            characteristics,
            offset,
            chunk.size as u32,
        ))
    });
    bald_pe_pdb_chunks::groups(
        spans
            .iter()
            .map(|(&(section, name, characteristics), &(start, end))| {
                (section, name, characteristics, start, end - start)
            })
            .chain(tables),
    )
}

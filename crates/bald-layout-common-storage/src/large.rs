//! x86-64 LARGE_COMMON retains common merging but allocates in the large-data area.
use anyhow::Result;
use bald_elf_abi::{Shdr, Sym};
use bald_elf_types::{
    SHF_ALLOC, SHF_WRITE, SHN_ABS, SHT_NOBITS, SHT_SYMTAB, STB_GLOBAL, STT_OBJECT,
};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileId, FileRef, GlobalId, InputSymbolId, ObjectFile, SymbolId};
use bald_resolve_types::{Definition, Resolution};
use bald_section_class::SectionClass;
use bytemuck::Zeroable;
use rustc_hash::FxHashSet;

fn original_indices(file: FileRef<'_>) -> Vec<usize> {
    if !file.section_features.has_large_common() {
        return vec![];
    }
    let Some(table) = file
        .sections
        .iter()
        .find(|section| section.sh_type == SHT_SYMTAB)
    else {
        return vec![];
    };
    let start = table.sh_offset as usize;
    let Some(bytes) = file
        .data
        .get(start..start.saturating_add(table.sh_size as usize))
    else {
        return vec![];
    };
    bytes
        .as_chunks::<{ std::mem::size_of::<Sym>() }>()
        .0
        .iter()
        .enumerate()
        .filter_map(|(index, bytes)| {
            let symbol: Sym = bytemuck::pod_read_unaligned(bytes);
            (symbol.st_shndx == 0xff02).then_some(index)
        })
        .collect()
}

/// LLD interprets the processor-specific index as an absolute definition.
pub fn lld_symbols<'a>(storage: &'a LinkStorage, files: &mut [FileRef<'a>]) {
    for file in files
        .iter_mut()
        .filter(|file| file.section_features.has_large_common())
    {
        let mut symbols = file.symbols.to_vec();
        for index in original_indices(file) {
            symbols[index].st_shndx = SHN_ABS;
        }
        // SAFETY: link-owned symbols and all source borrows outlive the object.
        *file = unsafe {
            storage.retain_borrowed(ObjectFile {
                symbols: storage.retain(symbols).as_slice(),
                ..**file
            })
        };
    }
}

pub fn materialize<'a>(
    storage: &'a LinkStorage,
    files: &mut Vec<FileRef<'a>>,
    resolution: &mut Resolution<'a>,
    discarded: &mut Vec<Option<Vec<bool>>>,
) -> Result<Vec<usize>> {
    let count = files.len();
    let eligible = ids(files, resolution);
    let mut assigned = FxHashSet::default();
    let mut added = vec![];
    for owner in 0..count {
        let source = files[owner];
        let ids: Vec<_> = original_indices(source)
            .into_iter()
            .filter_map(|index| {
                let id =
                    *resolution.file_globals[owner].get(index.checked_sub(source.first_global)?)?;
                (matches!(
                    resolution.globals[id.index()].def,
                    Definition::Common { .. }
                ) && eligible.contains(&id)
                    && assigned.insert(id))
                .then_some(id)
            })
            .collect();
        if ids.is_empty() {
            continue;
        }
        let file = FileId::from_usize_unchecked(files.len());
        let mut symbols = vec![Sym::zeroed()];
        let mut strtab = vec![0];
        let (mut size, mut alignment) = (0u64, 1u64);
        for &id in &ids {
            let global = &mut resolution.globals[id.index()];
            let Definition::Common {
                size: extent,
                align,
            } = global.def
            else {
                unreachable!()
            };
            let align = align.max(1);
            size = size.checked_add(align - 1).ok_or_else(|| {
                bald_error::implementation::missing("large COMMON alignment overflows")
            })? & !(align - 1);
            alignment = alignment.max(align);
            symbols.push(Sym {
                st_name: u32::try_from(strtab.len())
                    .map_err(bald_error::implementation::integer)?,
                st_info: (STB_GLOBAL << 4) | STT_OBJECT,
                st_other: global.visibility(),
                st_shndx: 1,
                st_value: size,
                st_size: extent,
            });
            strtab.extend_from_slice(global.name);
            strtab.push(0);
            global.def = Definition::Section(InputSymbolId::new(
                file,
                SymbolId::from_usize_unchecked(symbols.len() - 1),
            ));
            size = size.checked_add(extent).ok_or_else(|| {
                bald_error::implementation::missing("large COMMON storage overflows")
            })?;
        }
        let sections = storage
            .retain(vec![
                Shdr::zeroed(),
                Shdr {
                    sh_name: 1,
                    sh_type: SHT_NOBITS,
                    sh_flags: SHF_ALLOC | SHF_WRITE | 0x1000_0000,
                    sh_size: size,
                    sh_addralign: alignment,
                    ..Shdr::zeroed()
                },
            ])
            .as_slice();
        // SAFETY: link storage owns every substituted array and retains source borrows.
        let object = unsafe {
            storage.retain_borrowed(ObjectFile {
                sections,
                symbols: storage.retain(symbols).as_slice(),
                strtab: storage.retain(strtab).as_slice(),
                shstrtab: b"\0LARGE_COMMON\0",
                sec_name_lens: &[],
                sec_class: storage
                    .retain(sections.iter().map(SectionClass::of).collect::<Vec<_>>())
                    .as_slice(),
                common_storage: std::num::NonZeroU32::new(
                    u32::try_from(owner).map_err(bald_error::implementation::integer)? + 1,
                ),
                cache_record: None,
                relas: bald_input_relocations::RelaTables::empty(),
                lazy_relas: &[],
                alloc_rela_count: 0,
                copied_bytes: 0,
                merge_bytes: 0,
                symbol_features: Default::default(),
                has_merge_symbol: false,
                versioned_globals: false,
                may_have_link_order: false,
                has_deplibs: false,
                attributes_section: None,
                first_global: 1,
                gsym_meta: &[],
                comdat_groups: &[],
                comdat_order: &[],
                decompressed: None,
                shndx_ext: &[],
                ..*source
            })
        };
        resolution
            .file_globals
            .push(storage.with_arena(|arena| arena.copy_slice(&ids)));
        files.push(object);
        discarded.push(None);
        added.push(owner);
    }
    Ok(added)
}

/// Large-common names survive a GNU partial link without allocation.
pub fn ids(files: &[FileRef<'_>], resolution: &Resolution<'_>) -> FxHashSet<GlobalId> {
    let mut large: FxHashSet<_> = files
        .iter()
        .enumerate()
        .flat_map(|(file, object)| {
            original_indices(object)
                .into_iter()
                .filter_map(move |symbol| {
                    symbol
                        .checked_sub(object.first_global)
                        .and_then(|symbol| resolution.file_globals[file].get(symbol))
                        .copied()
                })
        })
        .collect();
    if large.is_empty() {
        return large;
    }
    for (file, object) in files.iter().enumerate() {
        let original: FxHashSet<_> = original_indices(object).into_iter().collect();
        for (index, symbol) in object.symbols.iter().enumerate().skip(object.first_global) {
            if symbol.st_shndx == bald_elf_types::SHN_COMMON
                && !original.contains(&index)
                && let Some(id) = resolution.file_globals[file].get(index - object.first_global)
            {
                large.remove(id);
            }
        }
    }
    large
}

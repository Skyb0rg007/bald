//! What a re-placing patch changed of the image's linker-made parts, as the
//! PDB's linker records describe them: the tables the data directories
//! reach before and after it (a new import directory, the rebuilt base
//! relocations, guard tables that moved), the import thunks it added, and
//! the groups its placed sections now reach.
use std::borrow::Cow;

use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA;
use bald_pdb_incremental_linker::{LinkerEdits, NewThunk};
use bald_pdb_model::ImportThunk;
use bald_pe_incr_image::image::Image as Overlay;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_pdb_chunks::{Bytes, Chunk, Image};
use rustc_hash::FxHashSet;

/// The patched image, as its pages read now.
struct Patched<'i, 'a>(&'i Overlay<'a>);

impl Bytes for Patched<'_, '_> {
    fn bytes(&self, at: usize, len: usize) -> Option<Cow<'_, [u8]>> {
        self.0.read(at, len)
    }
}

/// `groups`: the PDB has `S_COFFGROUP`s (lld-link writes none for MinGW).
#[expect(clippy::too_many_arguments)]
pub fn edits(
    state: &State,
    numbers: &[u16],
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    image: &Overlay<'_>,
    imported: &[(Vec<u8>, u64, u32)],
    library: &dyn Fn(&str) -> String,
    groups: bool,
) -> LinkerEdits {
    let mut edits = LinkerEdits {
        machine: state.machine,
        ..LinkerEdits::default()
    };
    let base = image.base();
    let patched = Patched(image);
    let (Some(old), Some(new)) = (Image::parse(&base), Image::parse(&patched)) else {
        return edits;
    };
    let size = if state.arm64() { 12 } else { 6 };
    let mut added: Vec<Chunk> = Vec::new();
    // The jumps it bound to new imports' address slots.
    for (name, rva, _) in imported {
        let names = &state.importable.names;
        let Ok(at) = names.binary_search_by_key(&name_key(name), |entry| entry.0) else {
            continue;
        };
        let entry = names[at].1;
        let (Some(spec), Some((section, offset, characteristics))) = (
            state.importable.specs.get((entry >> 1) as usize),
            new.place(*rva),
        ) else {
            continue;
        };
        if entry & 1 == 0 {
            continue;
        }
        edits.thunks.push(NewThunk {
            dll: spec.dll.clone(),
            library: library(&spec.library),
            thunk: ImportThunk {
                name: String::from_utf8_lossy(name).into_owned(),
                section,
                offset,
                size,
            },
            characteristics,
        });
        added.push(Chunk::new(*rva, u64::from(size)));
    }
    // Only the tables the patch changed are read again.
    let (mut gone, mut fresh) = (Vec::new(), Vec::new());
    for directory in bald_pe_pdb_chunks::TABLES {
        if old.table_identity(directory) == new.table_identity(directory) {
            continue;
        }
        let before: FxHashSet<Chunk> = old.table_chunks(directory).into_iter().collect();
        let after = new.table_chunks(directory);
        let now: FxHashSet<Chunk> = after.iter().copied().collect();
        gone.extend(before.iter().filter(|c| !now.contains(c)));
        fresh.extend(after.into_iter().filter(|c| !before.contains(c)));
    }
    edits.removed = bald_pe_pdb_chunks::contributions(&old, &gone, 0);
    added.extend(&fresh);
    edits.added = bald_pe_pdb_chunks::contributions(&new, &added, 0);
    // The groups now reach the changed objects' sections and new tables.
    let sections = objects
        .iter()
        .zip(layouts)
        .flat_map(|((_, object), layout)| {
            layout.placed.iter().filter_map(move |p| {
                let header = &object.sections[p.section];
                let size = if header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                    header.size_of_raw_data.max(header.virtual_size)
                } else {
                    header.size_of_raw_data
                };
                let section = *numbers.get(p.out as usize)?;
                (section != 0).then_some((
                    section,
                    object.section_name_at(p.section),
                    header.characteristics,
                    u32::try_from(p.off).ok()?,
                    size,
                ))
            })
        });
    let tables = fresh.iter().filter_map(|chunk| {
        let (section, offset, characteristics) = new.place(chunk.rva)?;
        Some((
            section,
            chunk.group?,
            characteristics,
            offset,
            chunk.size as u32,
        ))
    });
    // The re-sorted exception table: its group spans all its records.
    let pdata = state.pdata.and_then(|(out, used)| {
        let section = *numbers.get(out as usize)?;
        let (object, si) = objects
            .iter()
            .zip(layouts)
            .find_map(|((_, object), layout)| Some((object, *layout.pdata.first()?)))?;
        (section != 0 && used != 0).then_some((
            section,
            object.section_name_at(si),
            object.sections[si].characteristics,
            0,
            u32::try_from(used).ok()?,
        ))
    });
    if groups {
        edits.groups = bald_pe_pdb_chunks::groups(sections.chain(tables).chain(pdata));
    }
    edits
}

/// COMMONs are synthetic contributions, so ordinary input layouts cannot
/// infer their replacement ranges. Sizes exclude their private growth reserve.
pub fn common(
    state: &State,
    numbers: &[u16],
    changes: &[bald_pe_incr_common::Change],
    edits: &mut LinkerEdits,
    groups: bool,
) -> Result<(), String> {
    let contribution =
        |span: bald_pe_incr_common::Span| -> Result<bald_pdb_model::Contribution, String> {
            let output = state
                .outputs
                .get(span.output as usize)
                .ok_or("COMMON PDB output is absent")?;
            let section = *numbers
                .get(span.output as usize)
                .filter(|&&n| n != 0)
                .ok_or("COMMON PDB section is absent")?;
            let offset = span
                .rva
                .checked_sub(output.rva)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or("COMMON PDB coordinate overflows")?;
            let size = u32::try_from(span.size).map_err(|_| "COMMON PDB size overflows")?;
            Ok(bald_pdb_model::Contribution {
                module: 0,
                section,
                offset,
                size,
                characteristics: output.chars,
                data_crc: 0,
            })
        };
    for change in changes {
        if change.before == change.after {
            continue;
        }
        if let Some(before) = change.before {
            edits.removed.push(contribution(before)?);
        }
        if let Some(after) = change.after {
            let value = contribution(after)?;
            if groups {
                edits.groups.push(bald_pdb_model::CoffGroup {
                    name: b".bss".to_vec(),
                    section: value.section,
                    offset: value.offset,
                    size: value.size,
                    characteristics: value.characteristics,
                });
            }
            edits.added.push(value);
        }
    }
    Ok(())
}

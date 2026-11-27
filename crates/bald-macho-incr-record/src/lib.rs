use bald_macho_ids::{AtomId, InputSymbolId};
use bald_macho_incr_live::placement::{defines_external, slot};
use bald_macho_incr_live::{atom_key, atom_symbols};
use bald_macho_incr_refs::commons::allocated;
use bald_macho_incr_state::{AtomState, GlobalState, IncrState, ObjectState, SectionState};
use bald_macho_names::NameId;
use bald_macho_patch_snapshot::record::{IncrementalSource, PatchSource};
use rustc_hash::{FxHashMap, FxHashSet};
/// The state of the image with `uuid`, or `None` if the link was not
/// incremental.
pub fn record(uuid: [u8; 16], source: &PatchSource<'_>) -> Option<IncrState> {
    let link = source.incremental.as_ref()?;
    let objects = &source.objects;
    // An atom another object's atom was folded into must keep its bytes.
    let shared: FxHashSet<AtomId> = (source.folds.iter())
        .filter(|(atom, representative)| atom.object() != representative.object())
        .map(|(_, &representative)| representative)
        .collect();
    let folded: FxHashSet<AtomId> = source.folds.keys().copied().collect();
    let mut cursor = vec![0u64; link.sections.len()];
    let mut states = Vec::with_capacity(objects.len());
    let mut names = FxHashSet::with_capacity_and_hasher(objects.len(), Default::default());
    // The frames the layout weighed, to slot them as it did.
    let frames: u64 = (objects.iter().enumerate())
        .flat_map(|(object_index, object)| {
            (object.sections.iter().enumerate()).filter_map(move |(atom_index, atom)| {
                let id = AtomId::from_indices_unchecked(object_index, atom_index);
                (atom.in_segment(bald_macho_types::Segment::Text)
                    && atom.is_section(bald_macho_types::SectionKind::EhFrame))
                .then_some((id, atom.size))
            })
        })
        .filter(|&(id, _)| source.placements.get(id).is_some() && !folded.contains(&id))
        .map(|(_, size)| size)
        .sum();
    // Code takes the room level the layout chose from the same atoms.
    let code: Vec<u64> = (objects.iter().enumerate())
        .flat_map(|(object_index, object)| {
            (object.sections.iter().enumerate()).filter_map(move |(atom_index, atom)| {
                let id = AtomId::from_indices_unchecked(object_index, atom_index);
                (atom.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0).then_some((id, atom.size))
            })
        })
        .filter(|&(id, _)| source.placements.get(id).is_some() && !folded.contains(&id))
        .map(|(_, size)| size)
        .collect();
    let slack = bald_input_types::IncrementalSlack {
        frames: bald_macho_core::eh_frame_slack(frames),
        code: bald_input_types::incremental_code_level(
            &code,
            objects.first().is_some_and(|object| object.cputype == bald_macho_types::CPU_TYPE_ARM64),
        ),
    };
    for (object_index, object) in objects.iter().enumerate() {
        // Changed-object lookup is by name. A repeated input would otherwise
        // replace just one of its contributions and certify the stale others.
        if !names.insert(object.name.as_str()) {
            return None;
        }
        let mut atoms = Vec::new();
        let by_atom = atom_symbols(object);
        let mut ranks: FxHashMap<(&str, &str), usize> = FxHashMap::default();
        for (atom_index, atom) in object.sections.iter().enumerate() {
            let rank = ranks.entry((atom.segname.as_str(), atom.sectname.as_str())).or_default();
            *rank += 1;
            let id = AtomId::from_indices_unchecked(object_index, atom_index);
            let Some(placement) = source.placements.get(id) else {
                continue;
            };
            if folded.contains(&id) {
                continue;
            }
            let section = link.sections.get(placement.out_sec.index())?;
            let slot = slot(atom, slack);
            let end = &mut cursor[placement.out_sec.index()];
            *end = (*end).max(placement.offset + slot);
            atoms.push(AtomState {
                key: atom_key(object, atom_index, *rank - 1, &by_atom[atom_index]),
                addr: section.addr + placement.offset,
                size: atom.size,
                slot,
                out_sec: u32::try_from(placement.out_sec.index()).ok()?,
                section_attrs: atom.flags & !bald_macho_types::SECTION_TYPE,
                pinned: defines_external(object, &by_atom[atom_index]) || shared.contains(&id),
                shared: shared.contains(&id),
            });
        }
        let mut seen = FxHashSet::default();
        let (mut refs, mut weak_refs) = bald_macho_incr_live::imports::references(
            object,
            |symbol_index| {
                let name = link.object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol_index));
                allocated(&mut cursor, link, name, &object.symbols[symbol_index]);
                if link.imports.objc_stub.contains_key(&name) {
                    return None;
                }
                ((link.globals.contains_key(&name)
                    || link.import_ordinal.contains_key(&name)
                    || link.imports.names.contains(&name))
                    && seen.insert(name))
                .then(|| name_string(link, name))
            },
            false,
            None,
        );
        let selector_refs = bald_macho_incr_refs::slots::selectors(
            objects,
            &source.placements,
            &link.object_names,
            &link.imports.objc_stub,
            object_index,
        );
        let mut dead_refs = if link.dead_strip {
            bald_macho_incr_live::imports::dead_references(
                object,
                &refs,
                |atom| {
                    let id = AtomId::from_indices_unchecked(object_index, atom);
                    source.placements.get(id).is_some() && !folded.contains(&id)
                },
                |symbol| {
                    link.names.get(link.object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol)))
                },
            )
        } else {
            Vec::new()
        };
        if !selector_refs.is_empty() {
            dead_refs.retain(|name| name != "_objc_msgSend");
        }
        bald_macho_incr_refs::slots::objc_references(&mut refs, &mut weak_refs, !selector_refs.is_empty());
        states.push(ObjectState {
            commons: bald_macho_incr_refs::commons::shape(object, |name| {
                link.names
                    .find(name)
                    .is_some_and(|name| matches!(link.globals.get(&name), Some(bald_macho_core::Def::Common { .. })))
            }),
            selector_refs,
            name: object.name.clone(),
            atoms,
            refs,
            weak_refs,
            dead_refs,
            weak_copies: (bald_macho_incr_live::weak::weak_copies(object))
                .map(|(symbol_index, hidden)| {
                    let name = link.object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol_index));
                    (name_string(link, name), hidden)
                })
                .collect(),
        });
    }
    // Codegen may remove an IR declaration while its source still determines
    // the load command's strength. Keep those declarations on an immutable
    // generated contribution, independently of native users of the same name.
    if let Some(index) = objects.iter().position(|object| object.lto_generated) {
        let object = &mut states[index];
        for (name, weak) in &link.lto_facts.references {
            let Some(id) = link.names.find(name) else { continue };
            if link.globals.contains_key(&id) || !link.import_ordinal.contains_key(&id) {
                continue;
            }
            let name = name_string(link, id);
            if !object.refs.contains(&name) {
                object.refs.push(name.clone());
                object.dead_refs.push(name.clone());
                if *weak {
                    object.weak_refs.push(name.clone());
                }
            } else if !weak {
                object.weak_refs.retain(|old| old != &name);
            }
        }
        object.weak_refs.sort_unstable();
        object.weak_refs.dedup();
        object.dead_refs.sort_unstable();
        object.dead_refs.dedup();
    }
    let mut globals = bald_macho_incr_refs::globals(source, link);
    let mut indices: FxHashMap<_, _> = globals.iter().enumerate().map(|(i, global)| (global.name.clone(), i)).collect();
    for (name, weak) in &link.lto_facts.definitions {
        let name = String::from_utf8_lossy(name).into_owned();
        if let Some(&index) = indices.get(&name) {
            globals[index].flags |= GlobalState::LTO;
        } else {
            indices.insert(name.clone(), globals.len());
            globals.push(GlobalState {
                name,
                addr: 0,
                definer: None,
                flags: GlobalState::LTO | if *weak { GlobalState::WEAK } else { 0 },
            });
        }
    }
    // The stub and GOT tables are the linker's own: their used slots end
    // at the last one assigned.
    for (index, section) in link.sections.iter().enumerate() {
        let (slots, width): (Vec<u64>, u64) = match bald_macho_types::SectionKind::of(&section.sectname) {
            bald_macho_types::SectionKind::Stubs => (
                (link.imports.stub.values().chain(link.imports.weak_stub.values()).copied()).collect(),
                u64::from(section.reserved2.max(1)),
            ),
            bald_macho_types::SectionKind::Got => (
                (link
                    .imports
                    .got
                    .values()
                    .chain(link.imports.local_got.values())
                    .chain(link.imports.local_got_symbol.values())
                    .copied())
                .collect(),
                8,
            ),
            bald_macho_types::SectionKind::CompactUnwind
            | bald_macho_types::SectionKind::EhFrame
            | bald_macho_types::SectionKind::ObjcImageInfo
            | bald_macho_types::SectionKind::ModInitFunc
            | bald_macho_types::SectionKind::ModTermFunc
            | bald_macho_types::SectionKind::InitOffsets
            | bald_macho_types::SectionKind::CgProfile
            | bald_macho_types::SectionKind::StubHelper
            | bald_macho_types::SectionKind::ObjcStubs
            | bald_macho_types::SectionKind::ThreadPtrs
            | bald_macho_types::SectionKind::UnwindInfo
            | bald_macho_types::SectionKind::Other => continue,
        };
        cursor[index] = slots.iter().map(|&slot| slot - section.addr + width).max().unwrap_or(0);
    }
    let arch = (objects.first()).and_then(|o| bald_macho_core::Arch::from_cputype(o.cputype));
    let mut objc = bald_macho_incr_refs::slots::objc(link, &cursor, arch);
    objc.count(states.iter().flat_map(|object| object.selector_refs.values()));
    let sections = (link.sections.iter().zip(cursor))
        .map(|(section, cursor)| SectionState {
            segname: section.segname.clone(),
            sectname: section.sectname.clone(),
            flags: section.flags,
            align_pow2: section.align_pow2,
            addr: section.addr,
            offset: u64::from(section.offset),
            size: section.size,
            cursor,
        })
        .collect();
    Some(IncrState {
        optional_dylibs: link.optional_dylibs.clone(),
        has_weak_exports: link.has_weak_exports,
        has_weak_dylib_exports: link.has_weak_dylib_exports,
        uuid,
        strings_used: 0,
        object_bytes: objects.iter().map(|object| object.data.len() as u64).sum(),
        sections,
        globals,
        imports: bald_macho_incr_refs::slots::imports(link, &objc),
        local_got: (link.imports.local_got.iter()).map(|(&name, &slot)| (name_string(link, name), slot)).collect(),
        local_symbol_slots: bald_macho_incr_refs::slots::record(link)?,
        objects: states,
    })
}
fn name_string(link: &IncrementalSource<'_>, name: NameId) -> String {
    String::from_utf8_lossy(link.names.get(name)).into_owned()
}

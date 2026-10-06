//! Record the re-placing patch's state at the end of a full incremental link.
use crate::state::{
    ObjectDetail, ObjectState, OutputState, Pinned, Resolved, SectionState, State, name_key,
};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_CNT_CODE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_write_plan::{Def, NO_RVA};
use bald_pe_write_prepare::Prepared;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// A section's identity across edits of its object: its name, then its
/// COMDAT leader, its associative parent's identity, or its ordinal among
/// the object's other sections of that name.
pub fn section_keys(
    object: &CoffObject<'_>,
    comdats: &[Option<bald_pe_comdat::Comdat<'_>>],
) -> Vec<Vec<u8>> {
    use bald_pe_comdat::Comdat;
    let mut ordinals: FxHashMap<&[u8], usize> = FxHashMap::default();
    let mut keys: Vec<Vec<u8>> = (0..object.sections.len())
        .map(|si| {
            let name = object.section_name_at(si);
            let mut key = name.to_vec();
            match comdats.get(si).copied().flatten() {
                Some(Comdat::Leader { key: leader, .. }) => {
                    key.extend_from_slice(b"\0c\0");
                    key.extend_from_slice(leader);
                }
                Some(Comdat::Associative { .. }) => {}
                _ => {
                    let ordinal = ordinals.entry(name).or_default();
                    key.extend_from_slice(format!("\0#{ordinal}").as_bytes());
                    *ordinal += 1;
                }
            }
            key
        })
        .collect();
    for si in 0..keys.len() {
        if let Some(Some(Comdat::Associative { parent })) = comdats.get(si) {
            let parent = keys[parent.index()].clone();
            keys[si].extend_from_slice(b"\0a\0");
            keys[si].extend_from_slice(&parent);
        }
    }
    keys
}

pub struct Inputs<'r, 'a> {
    pub objects: &'r [CoffObject<'a>],
    pub prepared: &'r Prepared<'a>,
    pub definitions: &'r bald_pe_names::names::NameMap<'a, Def>,
    pub absolutes: &'r FxHashMap<&'a [u8], u64>,
    pub local_rvas: &'r [Vec<u64>],
    pub import_slots: &'r FxHashMap<String, u64>,
    pub import_thunks: &'r FxHashMap<String, u64>,
    pub hot: &'r FxHashSet<String>,
    pub archives: &'r [(String, [u8; 16])],
    pub indexes: &'r [bald_pe_write_plan::ArchiveIndex],
    pub importable: &'r bald_pe_write_plan::Importable,
    pub digests: &'r [[u8; 16]],
    /// Per object, its PDB type-merge state, if recorded.
    pub pdb_states: &'r [Vec<u8>],
    pub machine: u16,
    pub image_base: u64,
    pub image: &'r [u8],
}

pub fn record(inputs: &Inputs<'_, '_>) -> State {
    let p = inputs.prepared;
    let outputs = p
        .outsecs
        .iter()
        .enumerate()
        .map(|(index, o)| {
            let reserve = p.reserves.get(index).map_or((0, 0), |r| (r.0, r.0 + r.1));
            OutputState {
                name: o.name.clone(),
                chars: o.chars,
                rva: o.rva,
                file_off: o.file_off,
                size: o.size,
                reserve,
                cursor: reserve.0,
            }
        })
        .collect();
    let mut names: Vec<(u128, Resolved)> = inputs
        .definitions
        .par_iter()
        .map(|(name, def)| {
            let out = u32::try_from(def.out.index()).unwrap_or(u32::MAX);
            (name_key(name), Resolved::Defined { rva: def.rva, out })
        })
        .collect();
    names.extend(
        inputs
            .absolutes
            .iter()
            .map(|(name, &value)| (name_key(name), Resolved::Absolute(value))),
    );
    names.extend(inputs.import_slots.iter().map(|(name, &rva)| {
        (
            name_key(format!("__imp_{name}").as_bytes()),
            Resolved::Address(rva),
        )
    }));
    names.extend(
        inputs
            .import_thunks
            .iter()
            .map(|(name, &rva)| (name_key(name.as_bytes()), Resolved::Address(rva))),
    );
    // Aliases resolve as the full link resolved them, ahead of time: each
    // step tries definitions, absolutes, then import slots and thunks.
    let direct = |name: &[u8]| -> Option<Resolved> {
        if let Some(def) = inputs.definitions.get(name) {
            let out = u32::try_from(def.out.index()).unwrap_or(u32::MAX);
            return Some(Resolved::Defined { rva: def.rva, out });
        }
        if let Some(&value) = inputs.absolutes.get(name) {
            return Some(Resolved::Absolute(value));
        }
        let text = std::str::from_utf8(name).ok()?;
        match text.strip_prefix("__imp_") {
            Some(import) => inputs
                .import_slots
                .get(import)
                .map(|&rva| Resolved::Address(rva)),
            None => inputs
                .import_thunks
                .get(text)
                .map(|&rva| Resolved::Address(rva)),
        }
    };
    for map in [&p.coff_weak_by_source, &p.alternate_by_source] {
        for (&from, &to) in map {
            let mut name = to;
            for _ in 0..=p.coff_weak_by_source.len() + p.alternate_by_source.len() {
                if let Some(resolved) = direct(name) {
                    names.push((name_key(from), resolved));
                    break;
                }
                match p
                    .coff_weak_by_source
                    .get(name)
                    .or_else(|| p.alternate_by_source.get(name))
                {
                    Some(&next) => name = next,
                    None => break,
                }
            }
        }
    }
    // The first resolution of a name wins, in the full link's order.
    names.par_sort_by_key(|entry| entry.0);
    names.dedup_by_key(|entry| entry.0);
    let objects = inputs
        .objects
        .par_iter()
        .enumerate()
        .map(|(oi, object)| ObjectState {
            name: object.name.clone(),
            digest: inputs.digests[oi],
            detail: inputs
                .hot
                .contains(&object.name)
                .then(|| detail(inputs, oi, object)),
        })
        .collect();
    let pdata = p.out_index.get(b".pdata".as_slice()).map(|out| {
        let used = p
            .reserves
            .get(out.index())
            .filter(|reserve| reserve.1 != 0)
            .map_or(p.outsecs[out.index()].size, |reserve| reserve.0);
        (u32::try_from(out.index()).unwrap_or(u32::MAX), used)
    });
    State {
        machine: inputs.machine,
        image_base: inputs.image_base,
        // The relink cache proves the output's identity; no hash is needed.
        image_hash: [0; 16],
        outputs,
        names,
        added: Vec::new(),
        archives: inputs.archives.to_vec(),
        indexes: inputs.indexes.to_vec(),
        importable: inputs.importable.clone(),
        objects,
        pdata,
        rest_at: 0,
    }
}

fn detail(inputs: &Inputs<'_, '_>, oi: usize, object: &CoffObject<'_>) -> ObjectDetail {
    let p = inputs.prepared;
    let keys = section_keys(object, &p.comdats[oi]);
    let mut sections = Vec::new();
    for (si, placement) in p.placements[oi].iter().enumerate() {
        if placement.dropped || placement.folded {
            continue;
        }
        let header = &object.sections[si];
        sections.push(SectionState {
            key: keys[si].clone(),
            out: u32::try_from(placement.out.index()).unwrap_or(u32::MAX),
            off: placement.off,
            len: u64::from(header.size_of_raw_data),
            capacity: bald_pe_write_plan::incremental_slot(object, si),
        });
    }
    // External definitions this object is the source of, with the room a
    // jump would have at each: up to the next external in its section, or
    // the end of the section's slot. Data has none.
    let locals = &inputs.local_rvas[oi];
    let mut externals: Vec<(usize, u64, usize)> = Vec::new();
    for (i, symbol) in object.symbols.iter().enumerate() {
        if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
            continue;
        }
        let name = object.symbol_name(symbol);
        if !inputs
            .definitions
            .get(name)
            .is_some_and(|d| d.is_source(oi, i))
            || locals.get(i).is_none_or(|&rva| rva == NO_RVA)
        {
            continue;
        }
        externals.push((symbol.section_number as usize - 1, locals[i], i));
    }
    externals.sort_unstable_by_key(|e| (e.0, e.1));
    let pinned = externals
        .iter()
        .enumerate()
        .map(|(at, &(si, rva, i))| {
            let placement = p.placements[oi][si];
            let out = &p.outsecs[placement.out.index()];
            let code = object.sections[si].characteristics & IMAGE_SCN_CNT_CODE != 0;
            let slot_end =
                out.rva + placement.off + bald_pe_write_plan::incremental_slot(object, si);
            let next = externals
                .get(at + 1)
                .filter(|next| next.0 == si)
                .map_or(slot_end, |next| next.1);
            Pinned {
                name: object.symbol_name(&object.symbols[i]).to_vec(),
                rva,
                thunk_room: if code {
                    next.min(slot_end).saturating_sub(rva)
                } else {
                    0
                },
            }
        })
        .collect();
    ObjectDetail {
        sections,
        pinned,
        pdb_state: inputs.pdb_states.get(oi).cloned().unwrap_or_default(),
    }
}

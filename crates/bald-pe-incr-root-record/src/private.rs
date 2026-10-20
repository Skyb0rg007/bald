//! Bind a zero-sized boundary to the exact positive contribution it addresses.
use crate::Inputs;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_roots::{Action, Root};
use bald_pe_write_plan::Def;
use std::collections::BTreeMap;

pub(super) struct Candidate {
    name: u128,
    owner: u32,
    symbol: u32,
    source: u128,
    value: u32,
    rva: u64,
    out: u32,
    owned: bool,
}
pub(super) fn section_key(inputs: &Inputs<'_, '_>, oi: usize, si: usize) -> Vec<u8> {
    let object = &inputs.objects[oi];
    let roles = &inputs.prepared.comdats[oi];
    let ordinal = if bald_pe_incr_model::keys::numbered(roles[si]) {
        (0..si)
            .filter(|&before| {
                object.section_name_at(before) == object.section_name_at(si)
                    && bald_pe_incr_model::keys::numbered(roles[before])
            })
            .count()
    } else {
        0
    };
    bald_pe_incr_model::keys::section_key(object, roles, si, ordinal)
}
pub(super) fn candidate(inputs: &Inputs<'_, '_>, name: &[u8], def: Def) -> Option<Candidate> {
    let (oi, symbol) = def.source()?;
    let object = inputs.objects.get(oi)?;
    let sym = object.symbols.get(symbol)?;
    if sym.section_number <= 0 || sym.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
        return None;
    }
    let si = sym.section_number as usize - 1;
    let header = object.sections.get(si)?;
    let size = header.size_of_raw_data.max(header.virtual_size);
    let owned = size != 0 && sym.value == size;
    if size != 0 && !owned {
        return None;
    }
    if object.symbol_name(sym) != name {
        return None;
    }
    let section_name = object.section_name_at(si);
    if bald_pe_incr_ordered_state::group(section_name).is_some()
        || section_name == b".pdata"
        || section_name.starts_with(b".pdata$")
    {
        return None;
    }
    Some(Candidate {
        name: crate::name_key(name),
        owner: oi as u32,
        symbol: symbol as u32,
        source: crate::name_key(&section_key(inputs, oi, si)),
        value: sym.value,
        rva: def.rva,
        out: def.out.index() as u32,
        owned,
    })
}

pub(super) struct Seeds {
    pub added: Vec<(u128, Resolved)>,
    pub boundaries: Vec<(u128, u32, u32)>,
    pub sizes: Vec<(u128, u32)>,
}
pub(super) fn record(
    inputs: &Inputs<'_, '_>,
    mut candidates: Vec<Candidate>,
    roots: &mut Vec<Root>,
) -> Seeds {
    if candidates.is_empty() {
        return Seeds {
            added: Vec::new(),
            boundaries: Vec::new(),
            sizes: Vec::new(),
        };
    }
    candidates.sort_unstable_by_key(|c| (c.out, c.rva));
    let mut added = BTreeMap::new();
    let mut boundaries = Vec::new();
    let mut sizes = BTreeMap::new();
    candidates.retain(|candidate| {
        if !candidate.owned {
            return true;
        }
        let oi = candidate.owner as usize;
        let object = &inputs.objects[oi];
        let symbol = &object.symbols[candidate.symbol as usize];
        let si = symbol.section_number as usize - 1;
        let placement = inputs.prepared.placements[oi][si];
        let key = section_key(inputs, oi, si);
        let binding = bald_pe_incr_names::private_key(candidate.owner, &key);
        let start = inputs.prepared.outsecs[placement.out.index()].rva + placement.off;
        let out = placement.out.index() as u32;
        let header = &object.sections[si];
        added.insert(binding, Resolved::Defined { rva: start, out });
        sizes.insert(binding, header.size_of_raw_data.max(header.virtual_size));
        roots.push(Root {
            key: binding,
            action: Action::PrivateSection {
                owner: candidate.owner,
                section: candidate.source,
            },
        });
        roots.push(Root {
            key: candidate.name,
            action: Action::Alias(binding),
        });
        roots.push(Root {
            key: candidate.name,
            action: Action::SectionBoundary {
                owner: candidate.owner,
                section: candidate.source,
                symbol: Some(candidate.symbol),
            },
        });
        boundaries.push((candidate.name, candidate.value, candidate.value));
        false
    });
    if candidates.is_empty() {
        return Seeds {
            added: added.into_iter().collect(),
            boundaries,
            sizes: sizes.into_iter().collect(),
        };
    }
    let boundary_outputs: std::collections::BTreeSet<_> =
        candidates.iter().map(|c| c.out).collect();
    let mut bound = std::collections::BTreeSet::new();
    let mut positive = Vec::new();
    for (oi, object) in inputs.objects.iter().enumerate() {
        for (si, placement) in inputs.prepared.placements[oi].iter().enumerate() {
            let header = &object.sections[si];
            if boundary_outputs.contains(&(placement.out.index() as u32))
                && !placement.dropped
                && !placement.folded
                && header.size_of_raw_data.max(header.virtual_size) != 0
            {
                positive.push((
                    placement.out.index() as u32,
                    inputs.prepared.outsecs[placement.out.index()].rva + placement.off,
                    oi,
                    si,
                ));
            }
        }
    }
    positive.sort_unstable();
    for &(out, start, oi, si) in &positive {
        let header = &inputs.objects[oi].sections[si];
        let size = u64::from(header.size_of_raw_data.max(header.virtual_size));
        let first = candidates.partition_point(|c| (c.out, c.rva) < (out, start));
        for candidate in candidates[first..]
            .iter()
            .take_while(|c| c.out == out && c.rva < start + size)
        {
            // A value on an empty section may reach beyond an intervening
            // body. Residue equality alone does not prove that distance.
            let base = candidate
                .rva
                .checked_sub(u64::from(candidate.value))
                .unwrap();
            let first = positive.partition_point(|row| (row.0, row.1) < (out, base));
            if positive
                .get(first)
                .is_none_or(|row| (row.0, row.2, row.3) != (out, oi, si))
            {
                continue;
            }
            let key = section_key(inputs, oi, si);
            let binding = bald_pe_incr_names::private_key(oi as u32, &key);
            if inputs.names.search(binding).is_ok() {
                roots.push(Root {
                    key: candidate.name,
                    action: Action::Unknown,
                });
                continue;
            }
            added.insert(binding, Resolved::Defined { rva: start, out });
            sizes.insert(binding, u32::try_from(size).expect("COFF size fits u32"));
            roots.push(Root {
                key: binding,
                action: Action::PrivateSection {
                    owner: oi as u32,
                    section: crate::name_key(&key),
                },
            });
            roots.push(Root {
                key: candidate.name,
                action: Action::Alias(binding),
            });
            bound.insert(candidate.name);
            roots.push(Root {
                key: candidate.name,
                action: Action::BoundarySource {
                    owner: candidate.owner,
                    section: candidate.source,
                    symbol: Some(candidate.symbol),
                },
            });
            boundaries.push((
                candidate.name,
                candidate.value,
                u32::try_from(candidate.rva - start).expect("COFF contribution offset fits u32"),
            ));
        }
    }
    let mut unknown_outputs = std::collections::BTreeSet::new();
    for candidate in candidates.iter().filter(|c| !bound.contains(&c.name)) {
        roots.push(Root {
            key: candidate.name,
            action: Action::Unknown,
        });
        unknown_outputs.insert(candidate.out);
    }
    // A zero-sized boundary can denote padding or another owner's storage.
    // Stable names alone do not prove that relation after alignment/order drift.
    for output in boundary_outputs {
        if unknown_outputs.contains(&output) {
            roots.push(Root {
                key: bald_pe_incr_boundary_proof::output_key(output),
                action: Action::Unknown,
            });
        }
        let alignment = u32::try_from(inputs.prepared.outsecs[output as usize].align).unwrap();
        roots.push(Root {
            key: bald_pe_incr_boundary_proof::output_key(output),
            action: Action::TopologyOutput { output, alignment },
        });
        for (owner, object) in inputs.objects.iter().enumerate() {
            let lookup = |name: &[u8]| {
                let base = bald_pe_write_plan::canonical(name);
                inputs
                    .merges
                    .binary_search_by(|(n, _)| n.as_slice().cmp(base))
                    .ok()
                    .map(|at| inputs.merges[at].1)
                    .or_else(|| {
                        inputs
                            .prepared
                            .out_index
                            .get(base)
                            .map(|&out| inputs.prepared.canonical(out).index() as u32)
                    })
            };
            let shape = bald_pe_incr_boundary_proof::shape_selected(
                object,
                &inputs.prepared.comdats[owner],
                output,
                alignment,
                lookup,
                |si| {
                    let placement = inputs.prepared.placements[owner][si];
                    placement.dropped
                        || placement.folded
                        || inputs.prepared.canonical(placement.out).index() as u32 == output
                },
            );
            roots.push(Root {
                key: bald_pe_incr_boundary_proof::owner_key(owner as u32, output),
                action: Action::Topology {
                    owner: owner as u32,
                    output: output.try_into().unwrap(),
                    alignment,
                    shape,
                },
            });
        }
    }
    Seeds {
        added: added.into_iter().collect(),
        boundaries,
        sizes: sizes.into_iter().collect(),
    }
}

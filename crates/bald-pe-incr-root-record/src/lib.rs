//! Record concrete image fields and selection obligations behind external roots.
mod aliases;
pub mod observations;
mod private;
pub struct Inputs<'r, 'a> {
    pub weak: Option<&'r bald_pe_incr_weak_state::record::Proofs>,
    pub prepared: &'r bald_pe_write_prepare::Prepared<'a>,
    pub definitions: &'r bald_pe_names::names::NameMap<'a, bald_pe_write_plan::Def>,
    pub objects: &'r [bald_coff::CoffObject<'a>],
    pub names: &'r bald_pe_incr_names::Names<'a>,
    pub merges: &'r [(Vec<u8>, u32)],
    pub absolutes: &'r rustc_hash::FxHashMap<&'a [u8], u64>,
    pub import_slots: &'r rustc_hash::FxHashMap<String, u64>,
    pub import_thunks: &'r rustc_hash::FxHashMap<String, u64>,
    pub entry: &'r str,
    pub image: &'r [u8],
}
use bald_pe_incr_ordered_state::symbol_key as name_key;
use bald_pe_incr_roots::{Action, Root, Roots};
use bald_pe_incr_tables::headers::Headers;

fn number(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn export_slot(image: &[u8], headers: &Headers, ordinal: u16) -> Option<u32> {
    let (directory, size) = headers.directory(image, 0)?;
    if directory == 0 || size < 40 {
        return None;
    }
    let at = usize::try_from(headers.file_offset(u64::from(directory))?).ok()?;
    let index = u32::from(ordinal).checked_sub(number(image, at + 16)?)?;
    if index >= number(image, at + 20)? {
        return None;
    }
    let slot = number(image, at + 28)?.checked_add(index.checked_mul(4)?)?;
    let file = usize::try_from(headers.file_offset(u64::from(slot))?).ok()?;
    image.get(file..file.checked_add(4)?)?;
    Some(slot)
}

pub struct Recorded {
    pub roots: Option<Box<Roots<'static>>>,
    pub added: Vec<(u128, bald_pe_incr_model::Resolved)>,
}
/// Collect the uncommon definitions that can contribute root actions during
/// the caller's existing name pass. Ordinary external definitions contribute
/// no private boundary, alias-selection, or local import-pointer action.
#[inline]
pub fn observes(
    objects: &[bald_coff::CoffObject<'_>],
    direct: bool,
    name: &[u8],
    definition: bald_pe_write_plan::Def,
) -> bool {
    let Some((owner, symbol)) = definition.source() else {
        return name.starts_with(b"__imp_");
    };
    let Some(object) = objects.get(owner) else {
        return false;
    };
    let Some(symbol) = object.symbols.get(symbol) else {
        return false;
    };
    if symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
        return !direct;
    }
    if symbol.section_number <= 0 {
        return false;
    }
    object
        .sections
        .get(symbol.section_number as usize - 1)
        .is_some_and(|header| {
            let size = header.size_of_raw_data.max(header.virtual_size);
            size == 0 || symbol.value == size
        })
}

pub fn record(inputs: &Inputs<'_, '_>, observed: &[(&[u8], bald_pe_write_plan::Def)]) -> Recorded {
    let mut roots = Vec::new();
    let p = inputs.prepared;
    let mut push = |name: &[u8], action| {
        if !name.is_empty() {
            roots.push(Root {
                key: name_key(name),
                action,
            });
        }
    };
    for name in &p.forced_symbols {
        push(name, Action::Required);
    }
    if inputs.definitions.contains_key(inputs.entry.as_bytes()) {
        push(inputs.entry.as_bytes(), Action::Entry);
    }
    let headers = Headers::parse(inputs.image);
    for export in &p.export_requests {
        push(export.name.as_bytes(), Action::Selection);
        let action = if export.forwarder {
            Action::Selection
        } else {
            headers
                .as_ref()
                .and_then(|h| export_slot(inputs.image, h, export.ordinal))
                .map_or(Action::Unknown, Action::Export)
        };
        push(export.target.as_bytes(), action);
    }
    // Declarations keep selection facts; active aliases also record the exact
    // terminal provider selected by the full resolver.
    for &(from, to) in p.directive_aliases.iter().chain(&p.weak_aliases) {
        push(from, Action::Selection);
        push(to, Action::Selection);
    }
    for (&from, &to) in p.alternate_by_source.iter().chain(&p.coff_weak_by_source) {
        push(from, Action::Selection);
        push(to, Action::Selection);
    }
    let mut sources: std::collections::BTreeSet<_> = p
        .alternate_by_source
        .keys()
        .chain(p.coff_weak_by_source.keys())
        .copied()
        .collect();
    let mut candidates = Vec::new();
    let direct = p.weak_aliases.is_empty() && p.directive_aliases.is_empty();
    for &(name, def) in observed {
        if !direct
            && def.source().is_some_and(|(oi, si)| {
                inputs.objects[oi].symbols[si].storage_class
                    != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
            })
        {
            sources.insert(name);
        }
        if let Some(candidate) = private::candidate(inputs, name, def) {
            candidates.push(candidate);
        }
        if def.source().is_none()
            && !std::str::from_utf8(name)
                .ok()
                .is_some_and(|name| inputs.import_thunks.get(name) == Some(&def.rva))
            && let Some(target) = name.strip_prefix(b"__imp_")
            && inputs.definitions.contains_key(target)
        {
            push(
                target,
                u32::try_from(def.rva).map_or(Action::Unknown, Action::Pointer),
            );
        }
    }
    for from in sources {
        let action = aliases::action(inputs, from);
        push(from, action);
        if matches!(action, Action::Unknown | Action::Conditional) {
            let mut name = from;
            for _ in 0..=p.alternate_by_source.len() + p.coff_weak_by_source.len() {
                let Some(&next) = p
                    .coff_weak_by_source
                    .get(name)
                    .or_else(|| p.alternate_by_source.get(name))
                else {
                    break;
                };
                push(next, action);
                name = next;
            }
        }
    }
    let seeds = private::record(inputs, candidates, &mut roots);
    let mut roots = Roots::record(roots.into_iter());
    for (key, size) in seeds.sizes {
        roots.set_private_size(key, size);
    }
    for (key, symbol, offset) in seeds.boundaries {
        roots.set_boundary(key, symbol, offset);
    }
    roots.seal();
    Recorded {
        roots: (!roots.is_empty()).then(|| Box::new(roots)),
        added: seeds.added,
    }
}

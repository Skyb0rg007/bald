//! Retain explicit auto-import roots independently of current source sites.
#![forbid(unsafe_code)]
use bald_pe_incr_ordered_state::symbol_key;
use bald_pe_write_plan::PeOptions;
use bald_pe_write_prepare::Prepared;

pub fn record(
    bytes: &[u8],
    candidates: &[(u128, u128, Vec<u8>, u32)],
    prepared: &Prepared<'_>,
    opts: &PeOptions,
    objects: &[bald_coff::CoffObject<'_>],
    states: &[bald_pe_incr_model::ObjectState],
) -> Option<Vec<u8>> {
    let mut declarations = std::collections::BTreeMap::new();
    for (&from, &to) in prepared.coff_weak_by_source.iter().chain(&prepared.alternate_by_source) {
        declarations.entry(from).or_insert(to);
    }
    for &(from, to) in prepared.directive_aliases.iter().chain(&prepared.weak_aliases) {
        declarations.entry(from).or_insert(to);
    }
    let bytes = bald_pe_incr_pseudo_state::candidates::record(
        bytes,
        candidates.iter().map(|(base, import, name, _)| (*base, *import, name.as_slice())),
        std::iter::empty(),
        std::iter::empty(),
    )?;
    let bytes = bald_pe_incr_pseudo_state::candidates::declarations(
        &bytes,
        declarations.into_iter().map(|(from, to)| (symbol_key(from), symbol_key(to))),
    )?;
    let active: Vec<_> = opts
        .auto_import_symbols
        .iter()
        .map(|base| {
            let name = [b"__imp_".as_slice(), base.as_slice()].concat();
            (symbol_key(&name), name)
        })
        .collect();
    let bytes = bald_pe_incr_pseudo_state::candidates::record(
        &bytes,
        candidates.iter().map(|(base, key, name, _)| (*base, *key, name.as_slice())),
        prepared
            .forced_symbols
            .iter()
            .map(|name| symbol_key(name))
            .chain(
                prepared
                    .export_requests
                    .iter()
                    .filter(|export| !export.forwarder)
                    .map(|export| symbol_key(export.target.as_slice())),
            )
            // An alternate-name declaration supplies a fallback, not demand.
            // Include, export and entry requests remain roots without sites.
            .chain(std::iter::once(symbol_key(opts.entry.as_bytes()))),
        active.iter().map(|(key, name)| (*key, name.as_slice())),
    )?;
    let view = bald_pe_incr_pseudo_state::View::parse(&bytes)?;
    if let Some(session) = &opts.replan {
        bald_pe_incr_absolute::import_order::record(
            session,
            opts.incremental_generation,
            objects,
            candidates,
            opts.gnu_ld,
        );
        let _ = bald_pe_incr_absolute::record(
            session,
            opts.incremental_generation,
            objects,
            states,
            view,
            opts.allow_multiple_definition || opts.force_multiple,
        );
        let _ = bald_pe_incr_common::record(session, opts.incremental_generation, prepared);
    }
    let mut real = std::collections::BTreeSet::new();
    let scopes = objects
        .iter()
        .enumerate()
        .map(|(owner, object)| {
            let names = object
                .symbols
                .iter()
                .filter(|s| {
                    object.name != "<auto-import>" && s.storage_class != bald_coff_types::IMAGE_SYM_CLASS_STATIC
                })
                .filter_map(|symbol| {
                    let key = symbol_key(object.symbol_name(symbol));
                    if view.aliases().get(key).is_none() && view.provider_name(key).is_none() {
                        return None;
                    }
                    if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                            || symbol.common_size().is_some()
                            || (symbol.section_number > 0
                                && prepared
                                    .placements
                                    .get(owner)
                                    .and_then(|p| p.get(symbol.section_number as usize - 1))
                                    .is_some_and(|p| !p.dropped)))
                    {
                        real.insert(key);
                    }
                    Some(key)
                })
                .collect();
            Some((u32::try_from(owner).ok()?, names))
        })
        .collect::<Option<std::collections::BTreeMap<_, _>>>()?;
    let bytes = view.rebind_scopes(&bald_pe_incr_pseudo_scopes::record(u32::try_from(objects.len()).ok()?, scopes)?)?;
    let view = bald_pe_incr_pseudo_state::View::parse(&bytes)?;
    // Dormant declarations can already follow a real COMMON/ABS provider.
    // Preserve that generated ownership when no real source overrides them;
    // later native additions/removals use the same ownership lifecycle.
    if !real.iter().any(|&base| {
        view.aliases()
            .for_base(base)
            .any(|alias| !alias.owned && alias.source != alias.base && !real.contains(&alias.source))
    }) {
        return Some(bytes);
    }
    let rows = view
        .aliases()
        .rows()
        .map(|mut alias| {
            if alias.source != alias.base && real.contains(&alias.base) && !real.contains(&alias.source) {
                alias.owned = true;
            }
            alias
        })
        .collect::<Vec<_>>();
    view.rebind(&rows)
}

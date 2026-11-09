//! Expand explicit pattern roots against complete archive/IR summaries.
/// `--undefined-glob=<pattern>`: every symbol an archive member DEFINES that
/// matches becomes a `-u` name, which is what forces the member in and keeps
/// the symbol afterwards.
///
/// The patterns are expanded against the member summaries before extraction
/// rather than threaded into the fixpoint, because the fixpoint deliberately
/// works in hashes: it has no names to match against, and giving it some
/// would cost every link that never asked.
pub fn expand<'link>(
    lld: bool,
    undefined: &[bald_script_name::Name],
    undefined_globs: &[String],
    lazy_symbols: impl Iterator<Item = &'link [bald_input_types::LazySym<'link>]>,
) -> Vec<bald_script_name::Name> {
    let mut out = undefined.to_vec();
    if undefined_globs.is_empty() {
        return out;
    }
    let patterns: Vec<bald_symbol_pattern::Pattern> =
        undefined_globs.iter().map(|p| bald_symbol_pattern::Pattern::parse(p)).collect();
    let ordered = lld && patterns.len() > 1;
    let mut ranked = Vec::new();
    let mut seen: rustc_hash::FxHashSet<&[u8]> = Default::default();
    for syms in lazy_symbols {
        for sym in syms {
            let name = match sym {
                bald_input_types::LazySym::Def(n)
                | bald_input_types::LazySym::StrongDef(n)
                | bald_input_types::LazySym::Common(n) => *n,
                bald_input_types::LazySym::StrongUndef(_) | bald_input_types::LazySym::WeakUndef(_) => continue,
            };
            if let Some(rank) = patterns.iter().position(|p| p.matches(name))
                && seen.insert(name)
            {
                if ordered {
                    ranked.push((rank, name));
                } else {
                    out.push(name.into());
                }
            }
        }
    }
    // LLD processes each glob after reading the inputs, in option order.
    // Stable ranking keeps archive/symbol order inside each matching option.
    if ordered {
        ranked.sort_by_key(|&(rank, _)| rank);
        out.extend(ranked.into_iter().map(|(_, name)| name.into()));
    }
    out
}

/// Definition catalog only; insertion ranking is deferred until the read queue closes.
pub fn catalog_inputs<'link, T: bald_resolve_extract_types::ExtractionInput<'link>>(
    lld: bool,
    undefined: &[bald_script_name::Name],
    patterns: &[String],
    inputs: &[T],
) -> Vec<bald_script_name::Name> {
    let mut out = expand(
        lld,
        undefined,
        patterns,
        inputs.iter().filter_map(|input| match input.extraction_view() {
            bald_resolve_extract_types::ExtractionView::Summary { syms, lazy: true, .. } => Some(syms),
            bald_resolve_extract_types::ExtractionView::Summary { .. }
            | bald_resolve_extract_types::ExtractionView::Object(_)
            | bald_resolve_extract_types::ExtractionView::Dso(_) => None,
        }),
    );
    if lld && !patterns.is_empty() {
        // LLD handles matching shared symbols as -u references too, not
        // just as a reason to keep their provider. Register the demand
        // before resolution so normal import/GC/version rules apply.
        let patterns: Vec<_> = patterns.iter().map(|pattern| bald_symbol_pattern::Pattern::parse(pattern)).collect();
        let mut seen: rustc_hash::FxHashSet<&[u8]> = out.iter().map(|name| name.as_bytes()).collect();
        // An eager weak declaration is already a used SharedSymbol in LLD;
        // matching it must not turn its existing binding into a strong -u.
        for input in inputs {
            match input.extraction_view() {
                bald_resolve_extract_types::ExtractionView::Object(object) => {
                    for symbol in &object.symbols[object.first_global..] {
                        if symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK {
                            seen.insert(object.sym_name(symbol));
                        }
                    }
                }
                bald_resolve_extract_types::ExtractionView::Summary { syms, lazy: false, .. } => {
                    for symbol in syms {
                        if let bald_input_types::LazySym::WeakUndef(name) = symbol {
                            seen.insert(name);
                        }
                    }
                }
                bald_resolve_extract_types::ExtractionView::Summary { lazy: true, .. }
                | bald_resolve_extract_types::ExtractionView::Dso(_) => {}
            }
        }
        let mut extra = Vec::new();
        for input in inputs {
            if let bald_resolve_extract_types::ExtractionView::Dso(dso) = input.extraction_view() {
                for &name in dso.defs.keys() {
                    if patterns.iter().any(|pattern| pattern.matches(name)) && seen.insert(name) {
                        extra.push(name.into());
                    }
                }
            }
        }
        drop(seen);
        out.extend(extra);
    }
    out
}

/// LLD walks matching symbols in global symbol-table insertion order. An
/// earlier eager undefined reference inserts the lazy name too. Unextracted
/// members publish definitions, not their private undefined declarations.
pub fn expand_inputs<'link, T: bald_resolve_extract_types::ExtractionInput<'link>>(
    lld: bool,
    undefined: &[bald_script_name::Name],
    patterns: &[String],
    inputs: &[T],
) -> Vec<bald_script_name::Name> {
    expand_inputs_at_read(lld, undefined, patterns, inputs, None)
}

/// Observe member references at their actual read frontier after the ordinary
/// worklist has drained. Entry-loaded members are at EOF, after lazy names.
pub fn expand_inputs_at_read<'link, T: bald_resolve_extract_types::ExtractionInput<'link>>(
    lld: bool,
    undefined: &[bald_script_name::Name],
    patterns: &[String],
    inputs: &[T],
    read: Option<(&[bool], &[usize], &[usize])>,
) -> Vec<bald_script_name::Name> {
    use bald_input_types::LazySym;
    use bald_resolve_extract_types::ExtractionView;
    let mut out = catalog_inputs(lld, undefined, patterns, inputs);
    if !lld || patterns.is_empty() || out.len() - undefined.len() < 2 {
        return out;
    }
    let mut ranks: rustc_hash::FxHashMap<&[u8], (usize, usize, usize, usize)> = out[undefined.len()..]
        .iter()
        .map(|name| (name.as_bytes(), (usize::MAX, usize::MAX, usize::MAX, usize::MAX)))
        .collect();
    let mut arrivals = Vec::new();
    if let Some((_, order, frontiers)) = read {
        arrivals.extend((0..inputs.len()).map(|input| (frontiers.get(input).copied().unwrap_or(input), usize::MAX)));
        for (ordinal, &member) in order.iter().enumerate() {
            arrivals[member].1 = ordinal;
        }
    }
    for (input_index, input) in inputs.iter().enumerate() {
        let mut visit = |name: &[u8], key| {
            if let Some(rank) = ranks.get_mut(name) {
                *rank = (*rank).min(key);
            }
        };
        match input.extraction_view() {
            ExtractionView::Object(object) => {
                for (symbol_index, symbol) in object.symbols[object.first_global..].iter().enumerate() {
                    visit(object.sym_name(symbol), (input_index, 0, 0, symbol_index));
                }
            }
            ExtractionView::Summary { syms, lazy, .. } => {
                for (symbol_index, symbol) in syms.iter().enumerate() {
                    match symbol {
                        LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => {
                            visit(name, (input_index, 0, input_index, symbol_index))
                        }
                        LazySym::StrongUndef(name) | LazySym::WeakUndef(name) if !lazy => {
                            visit(name, (input_index, 0, 0, symbol_index))
                        }
                        LazySym::StrongUndef(name) | LazySym::WeakUndef(name) => {
                            if read.is_some_and(|(live, _, _)| live[input_index]) {
                                let (frontier, ordinal) = arrivals[input_index];
                                visit(name, (frontier, 1, ordinal, symbol_index));
                            }
                        }
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                let mut names: Vec<_> = dso
                    .defs
                    .iter()
                    .map(|(&name, sym)| (dso.definition_index(sym), name))
                    .chain(dso.refs.iter().map(|reference| (reference.symbol_index, reference.name)))
                    .collect();
                names.sort_unstable_by_key(|&(index, _)| index);
                for (symbol_index, name) in names {
                    visit(name, (input_index, 0, 0, symbol_index as usize));
                }
            }
        }
    }
    let patterns: Vec<_> = patterns.iter().map(|pattern| bald_symbol_pattern::Pattern::parse(pattern)).collect();
    let ordered: Vec<_> = out[undefined.len()..]
        .iter()
        .map(|name| {
            (patterns.iter().position(|pattern| pattern.matches(name.as_bytes())).unwrap(), ranks[name.as_bytes()])
        })
        .collect();
    // Own the keys before mutating `out`, whose names back the rank map.
    drop(ranks);
    let mut tail: Vec<_> = out.drain(undefined.len()..).zip(ordered).collect();
    tail.sort_by_key(|(_, key)| *key);
    out.extend(tail.into_iter().map(|(name, _)| name));
    out
}

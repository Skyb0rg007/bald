//! Replay only enabled LLD trace events from selected inputs and lazy catalogs.
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use std::collections::{HashMap, HashSet};

fn symbol<'link, T: ExtractionInput<'link>>(unit: &T, at: usize) -> Option<(&'link str, &'link [u8], bool, bool)> {
    match unit.extraction_view() {
        ExtractionView::Object(object) => {
            let symbol = object.symbols.get(object.first_global + at)?;
            let defined = symbol.st_shndx != bald_elf_types::SHN_UNDEF;
            Some((object.name, object.sym_name(symbol), defined, symbol.binding() != bald_elf_types::STB_WEAK))
        }
        ExtractionView::Summary { name, syms, .. } => {
            let (symbol, defined, strong) = match syms.get(at)? {
                LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => (*name, true, true),
                LazySym::StrongUndef(name) => (*name, false, true),
                LazySym::WeakUndef(name) => (*name, false, false),
            };
            Some((name, symbol, defined, strong))
        }
        ExtractionView::Dso(_) => None,
    }
}

pub(super) fn visit<'link, T: ExtractionInput<'link>>(
    units: &[T],
    live: &[bool],
    requested: &[String],
    roots: &bald_resolve_extract_types::Roots<'_>,
    ir: Option<&[bool]>,
    mut output: impl FnMut(std::fmt::Arguments<'_>),
) {
    let names: HashSet<&[u8]> = requested.iter().map(|name| name.as_bytes()).collect();
    let mut defined = HashSet::new();
    let mut demanded: HashSet<_> = roots.undefined.iter().chain(roots.forced).map(|name| name.as_bytes()).collect();
    let mut waiting: HashMap<&[u8], Vec<usize>> = HashMap::new();
    let mut emitted = vec![false; units.len()];
    let mut lazy_names = HashSet::new();
    let mut ir_defined = HashSet::new();
    let mut stack = Vec::new();
    for (index, unit) in units.iter().enumerate() {
        if emitted[index] {
            continue;
        }
        match unit.extraction_view() {
            ExtractionView::Summary { name, syms, lazy: true, .. } => {
                let immediate = live[index]
                    && syms.iter().any(|symbol| {
                        let name = symbol.name();
                        matches!(symbol, LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_))
                            && demanded.contains(name)
                            && !defined.contains(name)
                    });
                if !immediate {
                    for symbol in syms {
                        if matches!(symbol, LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_)) {
                            let symbol = symbol.name();
                            if names.contains(symbol) && !defined.contains(symbol) {
                                lazy_names.insert(symbol);
                                output(format_args!("{name}: lazy definition of {}", String::from_utf8_lossy(symbol)));
                            }
                            if live[index] {
                                waiting.entry(symbol).or_default().push(index);
                            }
                        }
                    }
                    continue;
                }
            }
            ExtractionView::Dso(dso) => {
                let mut matches: Vec<_> = dso.defs.iter().filter(|(name, _)| names.contains(**name)).collect();
                matches.sort_unstable_by_key(|(name, symbol)| (**symbol as *const _ as usize, **name));
                for (&name, _) in matches {
                    output(format_args!("{}: shared definition of {}", dso.name, String::from_utf8_lossy(name)));
                }
                defined.extend(dso.defs.keys().copied());
                continue;
            }
            ExtractionView::Object(_) | ExtractionView::Summary { .. } if !live[index] => continue,
            ExtractionView::Object(_) | ExtractionView::Summary { .. } => {}
        }
        emitted[index] = true;
        stack.push((index, 0));
        while let Some((current, at)) = stack.last_mut() {
            let Some((file, name, definition, strong)) = symbol(&units[*current], *at) else {
                stack.pop();
                continue;
            };
            *at += 1;
            if names.contains(name) {
                let what = if definition { "definition of" } else { "reference to" };
                output(format_args!("{file}: {what} {}", String::from_utf8_lossy(name)));
                if definition && ir.is_some_and(|flags| flags[*current]) {
                    ir_defined.insert(name);
                }
            }
            if definition {
                defined.insert(name);
            } else if strong && !defined.contains(name) {
                demanded.insert(name);
                if let Some(next) =
                    waiting.get(name).and_then(|members| members.iter().find(|&&member| !emitted[member]))
                {
                    emitted[*next] = true;
                    stack.push((*next, 0));
                }
            }
        }
    }
    for name in requested {
        if ir_defined.remove(name.as_bytes())
            || (lazy_names.remove(name.as_bytes()) && !defined.contains(name.as_bytes()))
        {
            output(format_args!("<internal>: reference to {name}"));
        }
    }
}

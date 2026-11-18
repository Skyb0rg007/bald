//! Replay only enabled LLD trace events from selected inputs and lazy catalogs.
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use std::collections::{HashMap, HashSet};

/// A global's file, name, whether it defines (and as a common), and
/// whether a reference to it is strong.
type Occurrence<'link> = (&'link str, &'link [u8], bool, bool, bool);

fn symbol<'link, T: ExtractionInput<'link>>(unit: &T, at: usize) -> Option<Occurrence<'link>> {
    match unit.extraction_view() {
        ExtractionView::Object(object) => {
            let symbol = object.symbols.get(object.first_global + at)?;
            let defined = symbol.st_shndx != bald_elf_types::SHN_UNDEF;
            let common = symbol.st_shndx == bald_elf_types::SHN_COMMON;
            let strong = symbol.binding() != bald_elf_types::STB_WEAK;
            Some((object.name, object.sym_name(symbol), defined, common, strong))
        }
        ExtractionView::Summary { name, syms, .. } => {
            let (symbol, defined, common, strong) = match syms.get(at)? {
                LazySym::Def(name) | LazySym::StrongDef(name) => (*name, true, false, true),
                LazySym::Common(name) => (*name, true, true, true),
                LazySym::StrongUndef(name) => (*name, false, false, true),
                LazySym::WeakUndef(name) => (*name, false, false, false),
            };
            Some((name, symbol, defined, common, strong))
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
    // Traced commons still common, by name, with the file that holds them.
    let mut commons: HashMap<&[u8], &str> = HashMap::new();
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
                // lld traces each dynamic symbol as it reads it: the
                // undefined ones, which a hashed table lists first, then the
                // definitions, except those a common already holds.
                for reference in &dso.refs {
                    if !matches!(reference.kind, bald_dynamic::DsoRefKind::Needed) && names.contains(reference.name) {
                        output(format_args!("{}: reference to {}", dso.name, String::from_utf8_lossy(reference.name)));
                    }
                }
                let mut matches: Vec<_> = (dso.defs.iter())
                    .filter(|(name, _)| names.contains(**name) && !commons.contains_key(**name))
                    .collect();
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
            let Some((file, name, definition, common, strong)) = symbol(&units[*current], *at) else {
                stack.pop();
                continue;
            };
            *at += 1;
            if names.contains(name) {
                let what = match (definition, common) {
                    (true, true) => "common definition of",
                    (true, false) => "definition of",
                    (false, _) => "reference to",
                };
                output(format_args!("{file}: {what} {}", String::from_utf8_lossy(name)));
                if common {
                    commons.entry(name).or_insert(file);
                } else if definition {
                    commons.remove(name);
                }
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
    // lld then turns the remaining commons into definitions, even under -r,
    // and says so.
    for name in requested {
        if let Some(file) = commons.get(name.as_bytes()) {
            output(format_args!("{file}: definition of {name}"));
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

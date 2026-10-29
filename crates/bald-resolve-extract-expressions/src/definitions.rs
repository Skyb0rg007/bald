//! A GNU PROVIDE is an extraction definition only after a real prior demand.
use anyhow::Result;
use bald_input_types::LazySym;
use bald_resolve_extract_types::expressions::Plan;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_script_name::Name;
type Definition = (Vec<u8>, usize, bool);

/// Whether an input has already introduced a name; unselected members do not.
pub fn observations<'link, T: ExtractionInput<'link>>(
    files: &[T],
    live: Option<&[bool]>,
    name: &[u8],
) -> (bool, bool, bool) {
    let (mut reference, mut definition, mut pending) = (false, false, false);
    for (index, file) in files.iter().enumerate() {
        if live.is_some_and(|live| !live[index]) {
            continue;
        }
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if object.sym_name(symbol) == name {
                        reference |= symbol.is_undef();
                        definition |= !symbol.is_undef();
                    }
                }
            }
            ExtractionView::Summary { syms, lazy, .. } => {
                for symbol in syms {
                    let (symbol_name, defined) = match symbol {
                        LazySym::StrongUndef(name) | LazySym::WeakUndef(name) => (*name, false),
                        LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => {
                            (*name, true)
                        }
                    };
                    if symbol_name == name {
                        if lazy && live.is_none() {
                            pending = true;
                        } else {
                            reference |= !defined;
                            definition |= defined;
                        }
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                definition |= dso.defs.contains_key(name) && !dso.as_needed;
                reference |= dso.strong_undefs.iter().any(|(n, _)| *n == name);
            }
        }
    }
    (reference, definition, pending)
}

pub fn prepare<'link, T: ExtractionInput<'link>>(
    files: &[T],
    definitions: &[Definition],
    (undefined, forced): (&[Name], &[Name]),
    expressions: Option<&Plan>,
    (lld, plain_prefix): (bool, bool),
    mut select: impl FnMut(&[T], &[Definition]) -> Result<Vec<bool>>,
) -> Result<Option<Vec<Definition>>> {
    if lld || !definitions.iter().any(|definition| definition.2) {
        return Ok(None);
    }
    let mut ordered = definitions.to_vec();
    ordered.sort_by_key(|definition| definition.1);
    let mut accepted: Vec<Definition> = Vec::with_capacity(ordered.len());
    for (name, position, provide) in ordered {
        if provide {
            let prefix = &files[..position.min(files.len())];
            let (mut reference, mut defined, pending) = observations(prefix, None, &name);
            if pending && !defined {
                let preceding: Vec<_> = accepted
                    .iter()
                    .map(|(name, position, _)| (name.clone(), *position, false))
                    .collect();
                if plain_prefix
                    && preceding.is_empty()
                    && expressions.is_none_or(|plan| plan.reads.is_empty())
                    && let Some(observed) =
                        crate::prefix::observations(prefix, undefined, forced, &name)
                {
                    (reference, defined) = observed;
                } else {
                    let live = select(prefix, &preceding)?;
                    (reference, defined, _) = observations(prefix, Some(&live), &name);
                }
            }
            reference |= forced.iter().any(|forced| forced.as_bytes() == name)
                || expressions.is_some_and(|plan| {
                    plan.reads
                        .iter()
                        .any(|read| read.position <= position && read.name.as_bytes() == name)
                });
            defined |= accepted.iter().any(|(prior, _, _)| *prior == name);
            if !reference || defined {
                continue;
            }
        }
        accepted.push((name, position, provide));
    }
    Ok(Some(accepted))
}

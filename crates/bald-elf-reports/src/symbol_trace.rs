//! Symbol-use reports use the pre-materialization input order and summaries.
//! Unselected members stay lazy; tracing never adds an extraction root.

use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use std::collections::HashSet;

pub fn report<'link, T: ExtractionInput<'link>>(
    units: &[T],
    live: &[bool],
    requested: &[String],
    lld: bool,
    ir: Option<&[bool]>,
) {
    if requested.is_empty() {
        return;
    }
    let names: HashSet<&[u8]> = requested.iter().map(|name| name.as_bytes()).collect();
    let mut resolved = HashSet::new();
    let mut lazy = HashSet::new();
    let mut ir_defined = HashSet::new();
    let mut emit = |file: &str, name: &'link [u8], what: &str| {
        if !names.contains(name) || what == "lazy definition of" && resolved.contains(name) {
            return;
        }
        match what {
            "lazy definition of" => {
                lazy.insert(name);
            }
            "definition of" | "shared definition of" => {
                resolved.insert(name);
            }
            _ => {}
        }
        eprintln!("bald: {file}: {what} {}", String::from_utf8_lossy(name));
    };
    for (index, unit) in units.iter().enumerate() {
        match unit.extraction_view() {
            ExtractionView::Object(object) if live[index] => {
                for symbol in &object.symbols[object.first_global..] {
                    emit(
                        object.name,
                        object.sym_name(symbol),
                        if symbol.st_shndx == bald_elf_types::SHN_UNDEF {
                            "reference to"
                        } else {
                            "definition of"
                        },
                    );
                }
            }
            ExtractionView::Summary { name, syms, .. } => {
                let is_ir = ir.is_some_and(|flags| flags[index]);
                let display = if is_ir && !lld {
                    format!("{name} (symbol from plugin)")
                } else {
                    name.to_owned()
                };
                for symbol in syms {
                    let (symbol, defined) = match symbol {
                        LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => {
                            (*name, true)
                        }
                        LazySym::StrongUndef(name) | LazySym::WeakUndef(name) => (*name, false),
                    };
                    if live[index] {
                        if is_ir && defined && names.contains(symbol) {
                            ir_defined.insert(symbol);
                        }
                        emit(
                            &display,
                            symbol,
                            if defined {
                                "definition of"
                            } else {
                                "reference to"
                            },
                        );
                    } else if lld && defined {
                        emit(name, symbol, "lazy definition of");
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                // DsoSym records occupy a single arena slice in dynsym order.
                // Sort just requested keys, deduplicating repeated -y options;
                // no extra index or traversal is added to ordinary DSO links.
                let mut matches: Vec<_> = dso
                    .defs
                    .iter()
                    .filter(|(name, _)| names.contains(**name))
                    .collect();
                matches
                    .sort_unstable_by_key(|(name, symbol)| (**symbol as *const _ as usize, **name));
                for (&symbol, _) in matches {
                    emit(
                        &dso.name,
                        symbol,
                        if lld {
                            "shared definition of"
                        } else {
                            "definition of"
                        },
                    );
                }
            }
            _ => {}
        }
    }
    // LLD's trace-only unresolved placeholders do not extract a lazy member.
    if lld {
        for name in requested {
            if ir_defined.remove(name.as_bytes())
                || (lazy.remove(name.as_bytes()) && !resolved.contains(name.as_bytes()))
            {
                eprintln!("bald: <internal>: reference to {name}");
            }
        }
    }
}

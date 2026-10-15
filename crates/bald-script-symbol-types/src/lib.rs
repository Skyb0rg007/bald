//! The symbol type and section of a script assignment outside SECTIONS
//! (`--defsym x=f+1` is one), as the reference linker gives them.
//!
//! GNU ld copies the type of the one defined symbol an assignment's
//! expression names (`ldexp.c`'s `assign_src`: `x = f + 1` is FUNC when `f`
//! is, `x = f - g` NOTYPE), and leaves the section to its evaluation, which
//! bald's script evaluator already follows. ld.lld copies a type only for a
//! bare symbol (`x = f`), and an expression is relative to the section of
//! the symbol it adds to (`f + 1`, `16 + f`), absolute for a difference of
//! two such symbols or a number.

use bald_elf_types::{STT_NOTYPE, STT_OBJECT};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution, ScriptSection, ScriptSymbol};
use bald_script_expr::{BinOp, Expr};
use bald_script_sections::{Command, Sections};
use rustc_hash::FxHashMap;

/// The assignments outside SECTIONS whose symbol differs from a plain
/// script symbol's (NOTYPE, placed as evaluated), ascending by global.
pub fn script_symbols(
    script: &Sections,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    ld_lld: bool,
) -> Vec<ScriptSymbol> {
    // The last assignment to a name is the one that counts, in order: a
    // type copied from an earlier one carries on.
    let mut assigned: Vec<(&str, &Expr)> = Vec::new();
    let mut last: FxHashMap<&str, usize> = FxHashMap::default();
    for command in &script.commands {
        if let Command::Assign(assign) = command
            && !assign.is_dot()
        {
            last.insert(&assign.name, assigned.len());
            assigned.push((&assign.name, &assign.expr));
        }
    }
    let mut types: FxHashMap<&str, u8> = FxHashMap::default();
    let mut symbols = Vec::new();
    for (index, &(name, expr)) in assigned.iter().enumerate() {
        let Some(global) = resolution.lookup_idx(name.as_bytes()) else {
            continue;
        };
        if !matches!(
            resolution.globals[global.index()].def,
            Definition::LinkerDefined
        ) {
            continue;
        }
        let symbol_type = |name: &str| -> Option<u8> {
            let global = resolution.lookup(name.as_bytes())?;
            match global.def {
                Definition::Section(r) => {
                    Some(files[r.file.index()].symbols[r.sym.index()].sym_type())
                }
                Definition::Dynamic { sym_type, .. } => Some(sym_type),
                // A COMMON is an object, in both linkers.
                Definition::Common { .. } => Some(STT_OBJECT),
                Definition::LinkerDefined => Some(types.get(name).copied().unwrap_or(STT_NOTYPE)),
                Definition::Absolute(_) => Some(STT_NOTYPE),
                _ => None,
            }
        };
        let (sym_type, section) = if ld_lld {
            let sym_type = match expr {
                Expr::Sym(target) if target != name => symbol_type(target),
                _ => None,
            };
            let section = match lld_base(expr, name, resolution, files) {
                Base::Relative(global) => ScriptSection::RelativeTo(global),
                Base::Absolute => ScriptSection::Absolute,
                Base::Unknown => ScriptSection::Evaluated,
            };
            (sym_type.unwrap_or(STT_NOTYPE), section)
        } else {
            // Every defined symbol the expression names, the assigned one
            // aside (GNU ld reads that as the old value).
            let mut named = Vec::new();
            symbols_named(expr, &mut named);
            let mut defined = named
                .into_iter()
                .filter(|target| *target != name)
                .filter_map(symbol_type);
            let sym_type = match (defined.next(), defined.next()) {
                (Some(sym_type), None) => sym_type,
                _ => STT_NOTYPE,
            };
            (sym_type, ScriptSection::Evaluated)
        };
        types.insert(name, sym_type);
        if last[name] == index && (sym_type != STT_NOTYPE || section != ScriptSection::Evaluated) {
            symbols.push(ScriptSymbol {
                global,
                sym_type,
                section,
            });
        }
    }
    symbols.sort_unstable_by_key(|symbol| symbol.global);
    symbols.dedup_by_key(|symbol| symbol.global);
    symbols
}

/// Every symbol an expression names, each time it names it.
fn symbols_named<'e>(expr: &'e Expr, out: &mut Vec<&'e str>) {
    match expr {
        Expr::Sym(name) => out.push(name),
        Expr::Neg(a)
        | Expr::Not(a)
        | Expr::LogicalNot(a)
        | Expr::Log2Ceil(a)
        | Expr::Absolute(a)
        | Expr::SegmentStart(_, a)
        | Expr::Assert(a, _)
        | Expr::DataSegmentEnd(a)
        | Expr::Align(None, a) => symbols_named(a, out),
        Expr::Bin(_, a, b)
        | Expr::Max(a, b)
        | Expr::Min(a, b)
        | Expr::Align(Some(a), b)
        | Expr::DataSegmentAlign(a, b)
        | Expr::DataSegmentRelroEnd(a, b) => {
            symbols_named(a, out);
            symbols_named(b, out);
        }
        Expr::Chain(first, rest) => {
            symbols_named(first, out);
            for (_, operand) in rest {
                symbols_named(operand, out);
            }
        }
        Expr::Cond(c, a, b) => {
            symbols_named(c, out);
            symbols_named(a, out);
            symbols_named(b, out);
        }
        _ => {}
    }
}

/// What ld.lld's expression value is relative to.
#[derive(Clone, Copy)]
enum Base {
    Relative(GlobalId),
    Absolute,
    /// Not modelled here (`ADDR`, `.`, a symbol the linker makes): the
    /// script evaluation's placement stands.
    Unknown,
}

fn lld_base(
    expr: &Expr,
    assigned: &str,
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
) -> Base {
    let base = |e: &Expr| lld_base(e, assigned, resolution, files);
    let combine = |op: BinOp, a: Base, b: Base| match (op, a, b) {
        (_, Base::Unknown, _) | (_, _, Base::Unknown) => Base::Unknown,
        (BinOp::Add, Base::Relative(g), _) | (BinOp::Add, _, Base::Relative(g)) => {
            Base::Relative(g)
        }
        (BinOp::Sub, a, Base::Absolute) => a,
        _ => Base::Absolute,
    };
    match expr {
        Expr::Num(_) => Base::Absolute,
        Expr::Sym(name) if name != assigned => {
            let Some(global) = resolution.lookup_idx(name.as_bytes()) else {
                return Base::Unknown;
            };
            match resolution.globals[global.index()].def {
                Definition::Section(r) if files[r.file.index()].symbols[r.sym.index()].is_abs() => {
                    Base::Absolute
                }
                Definition::Section(_) => Base::Relative(global),
                Definition::Absolute(_) => Base::Absolute,
                _ => Base::Unknown,
            }
        }
        Expr::Neg(a) | Expr::Not(a) => match base(a) {
            Base::Unknown => Base::Unknown,
            _ => Base::Absolute,
        },
        Expr::Bin(op, a, b) => combine(*op, base(a), base(b)),
        Expr::Chain(first, rest) => rest.iter().fold(base(first), |acc, (op, operand)| {
            combine(*op, acc, base(operand))
        }),
        _ => Base::Unknown,
    }
}

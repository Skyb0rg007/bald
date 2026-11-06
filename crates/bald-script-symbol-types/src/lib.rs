//! Symbol types, visibility and section provenance of script assignments.
//! GNU also inherits metadata for assignments inside section bodies.
//!
//! GNU ld copies the type of the one defined symbol an assignment's
//! expression names (`ldexp.c`'s `assign_src`: `x = f + 1` is FUNC when `f`
//! is, `x = f - g` NOTYPE), and leaves the section to its evaluation, which
//! bald's script evaluator already follows. ld.lld copies a type only for a
//! bare symbol (`x = f`), and an expression is relative to the section of
//! the symbol it adds to (`f + 1`, `16 + f`), absolute for a difference of
//! two such symbols or a number.

mod condition;
pub mod offsets;
pub mod snapshots;
mod visibility;

use bald_elf_types::{STT_NOTYPE, STT_OBJECT};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution, ScriptSection, ScriptSymbol};
use bald_script_expr::Expr;
use bald_script_operators::BinOp;
use bald_script_sections::{Command, SecCommand, Sections};
use bald_script_type_choices::native::{Native, NativeTypes};
use rustc_hash::FxHashMap;

/// Assignments with inherited metadata, ascending by global.
pub fn script_symbols(
    script: &Sections,
    files: &[FileRef<'_>],
    resolution: &mut Resolution<'_>,
    ld_lld: bool,
) -> Vec<ScriptSymbol> {
    if ld_lld {
        bald_script_type_choices::prime(script, files, resolution);
    }
    script_symbols_observed(script, files, resolution, ld_lld, None)
}

pub fn apply_choices(
    script: &Sections,
    files: &[FileRef<'_>],
    resolution: &mut Resolution<'_>,
    choices: &bald_script_type_choices::Choices,
) {
    let observed = script_symbols_observed(script, files, resolution, true, Some(choices));
    for symbol in observed {
        match resolution.script_symbols.binary_search_by_key(&symbol.global, |symbol| symbol.global) {
            Ok(index) => resolution.script_symbols[index] = symbol,
            Err(index) => resolution.script_symbols.insert(index, symbol),
        }
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
fn script_symbols_observed(
    script: &Sections,
    files: &[FileRef<'_>],
    resolution: &mut Resolution<'_>,
    ld_lld: bool,
    choices: Option<&bald_script_type_choices::Choices>,
) -> Vec<ScriptSymbol> {
    // The last assignment to a name is the one that counts, in order: a
    // type copied from an earlier one carries on.
    let effective: rustc_hash::FxHashSet<_> = script
        .effective_assignments()
        .filter(|a| a.provide)
        .filter(|a| resolution.lookup(a.name.as_bytes()).is_some_and(|g| matches!(g.def, Definition::LinkerDefined)))
        .map(|a| a.id)
        .collect();
    let mut assigned: Vec<(&[u8], &Expr)> = Vec::new();
    let mut ids = choices.map(|_| Vec::new());
    let mut last: FxHashMap<&[u8], usize> = FxHashMap::default();
    for assign in script.commands().iter().flat_map(|command| {
        let (top, body): (Option<_>, &[SecCommand]) = match command {
            Command::Assign(a) => (Some(a), &[]),
            Command::Output(o) => (None, &o.body),
            Command::Discard(_) | Command::Assert(..) => (None, &[]),
        };
        top.into_iter().chain(body.iter().filter_map(|command| match command {
            SecCommand::Assign(a) => Some(a),
            SecCommand::Input(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
        }))
    }) {
        if !assign.is_dot() && (!assign.provide || effective.contains(&assign.id)) {
            last.insert(&assign.name, assigned.len());
            assigned.push((&assign.name, &assign.expr));
            if let Some(ids) = &mut ids {
                ids.push(assign.id);
            }
        }
    }
    let types = assignment_types(&assigned, &last, files, resolution, ld_lld, choices.zip(ids.as_deref()), &|name| {
        script.overrides().segment(name)
    });
    let mut symbols = Vec::new();
    let alias_values = std::cell::OnceCell::new();
    for (index, &(name, expr)) in assigned.iter().enumerate() {
        let Some(global) = resolution.lookup_idx(name) else {
            continue;
        };
        if !matches!(resolution.globals[global.index()].def, Definition::LinkerDefined) {
            continue;
        }
        if name == b"_DYNAMIC" {
            resolution.globals[global.index()].visibility = 2;
        }
        let section = if ld_lld {
            match lld_base(expr, name, resolution, files) {
                Base::Relative(global) => ScriptSection::RelativeTo(global),
                Base::Absolute => ScriptSection::Absolute,
                Base::Unknown => ScriptSection::Evaluated,
            }
        } else {
            ScriptSection::Evaluated
        };
        let (sym_type, visibility, thumb) = types[index];
        if !ld_lld && last[name] == index {
            let symbol = &mut resolution.globals[global.index()];
            symbol.visibility = bald_resolve_types::merge_visibility(symbol.visibility(), visibility);
        }
        if last[name] == index
            && (sym_type != STT_NOTYPE
                || section != ScriptSection::Evaluated
                || choices.is_some()
                || matches!(expr, Expr::Sym(target) if !ld_lld && target != name))
        {
            // GNU ld copies the rest of a bare symbol's st_other too
            // (ppc64's local entry); ld.lld does not.
            let mut value = expr;
            let alias = loop {
                match value {
                    Expr::Sym(target) if !ld_lld && target != name => break resolution.lookup_idx(target),
                    Expr::Cond(c, a, b) if !ld_lld => {
                        let assignments = alias_values
                            .get_or_init(|| condition::Assignments::new(&assigned, files, resolution, false));
                        let defined = |name: &[u8]| assignments.defined(name, index, resolution);
                        let assigned = |name: &[u8]| assignments.value(name, index);
                        value = match condition::value(c, files, resolution, &defined, &assigned, false) {
                            Some(0) => b,
                            Some(_) => a,
                            None => break None,
                        };
                    }
                    _ => break None,
                }
            };
            symbols.push(ScriptSymbol { global, sym_type, section, alias, thumb });
        }
    }
    // Direct aliases inherit metadata before relocation scanning, as their
    // values and sections already do in layout. Keep them out of the script's
    // assignment history: DEFINED(alias) can see a command-line definition
    // even before any script statement. The script's own overrides still win.
    if !resolution.linker_aliases.is_empty() && !symbols.is_empty() {
        let scripted: rustc_hash::FxHashSet<_> = script.symbols().into_iter().map(|(name, ..)| name).collect();
        let mut inherited: FxHashMap<_, _> =
            symbols.iter().map(|symbol| (resolution.globals[symbol.global.index()].name, *symbol)).collect();
        for &(alias, target) in &resolution.linker_aliases {
            if scripted.contains(alias) {
                continue;
            }
            if let Some(mut symbol) = inherited.get(target).copied()
                && let Some(global) = resolution.lookup_idx(alias)
                && matches!(resolution.globals[global.index()].def, Definition::LinkerDefined)
            {
                symbol.global = global;
                inherited.insert(alias, symbol);
                symbols.push(symbol);
            }
        }
    }
    symbols.sort_unstable_by_key(|symbol| symbol.global);
    symbols.dedup_by_key(|symbol| symbol.global);
    symbols
}

#[derive(Clone, Copy)]
enum TypeSource {
    Value((u8, u8, bool)),
    Assignment(usize, u8),
    Visiting,
}

/// Metadata follows assignment dependencies, not text order: a forward TLS alias
/// must already be TLS when its value is made relative to the TLS segment.
/// Each node copies one type or supplies a constant. Resolve that graph once,
/// iteratively, so long chains take linear work and no recursive stack.
fn assignment_types(
    assigned: &[(&[u8], &Expr)],
    last: &FxHashMap<&[u8], usize>,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    ld_lld: bool,
    choices: Option<(&bald_script_type_choices::Choices, &[bald_script_expr::AssignId])>,
    segment: &dyn Fn(&str) -> Option<u64>,
) -> Vec<(u8, u8, bool)> {
    let condition_values = std::cell::OnceCell::new();
    let mut previous = (assigned.len() != last.len()).then(FxHashMap::default);
    let mut nondefault_history = false;
    let mut sources = Vec::with_capacity(assigned.len());
    let mut native_types = NativeTypes::default();
    for (index, &(name, expr)) in assigned.iter().enumerate() {
        let source = |name: &[u8]| {
            Some(match native_types.get(name, files, resolution)? {
                Native::Value((kind, visibility)) => {
                    let thumb = !ld_lld
                        && files.first().is_some_and(|f| f.e_machine == bald_elf_types::EM_ARM)
                        && resolution.lookup(name).is_some_and(|g| match g.def {
                            Definition::Section(r) => {
                                let file = &files[r.file.index()];
                                file.e_machine == bald_elf_types::EM_ARM
                                    && file.symbols[r.sym.index()].st_value & 1 != 0
                                    && kind == bald_elf_types::STT_FUNC
                            }
                            Definition::Common { .. }
                            | Definition::LinkerDefined
                            | Definition::Absolute { .. }
                            | Definition::WeakUndef
                            | Definition::DeferredUndef
                            | Definition::Dynamic { .. }
                            | Definition::DiscardedCommon { .. } => false,
                        });
                    TypeSource::Value((kind, visibility, thumb))
                }
                Native::Script(visibility) => previous
                    .as_ref()
                    .and_then(|previous| previous.get(name))
                    .or_else(|| last.get(name))
                    .copied()
                    .map_or(TypeSource::Value((STT_NOTYPE, visibility, false)), |index| {
                        TypeSource::Assignment(index, visibility)
                    }),
            })
        };
        let defined = |name: &[u8]| {
            if let Some(&last) = last.get(name) {
                return previous.as_ref().is_some_and(|p| p.contains_key(name)) || last < index;
            }
            resolution
                .lookup(name)
                .is_some_and(|global| !matches!(global.def, Definition::WeakUndef | Definition::DeferredUndef))
        };
        let value = |name: &[u8]| {
            condition_values
                .get_or_init(|| condition::Assignments::new(assigned, files, resolution, ld_lld))
                .value(name, index)
        };
        let condition = |expr: &Expr| condition::value(expr, files, resolution, &defined, &value, ld_lld);
        let kind = if ld_lld {
            choices
                .and_then(|(choices, ids)| choices.get(&ids[index]))
                .map_or_else(
                    || lld_value_symbol(expr, &condition, segment),
                    |name| name.as_ref().map(|name| name.as_bytes()),
                )
                .and_then(source)
                .unwrap_or(TypeSource::Value((STT_NOTYPE, 0, false)))
        } else {
            let mut named = Vec::new();
            symbols_named(expr, &mut named, &condition);
            let mut defined = named.into_iter().filter_map(source);
            match (defined.next(), defined.next()) {
                (Some(source), None) => source,
                // Without one source symbol (a number or a multi-symbol
                // expression), GNU retains the previously assigned type.
                _ => previous.as_ref().and_then(|previous| previous.get(name)).copied().map_or_else(
                    || {
                        let original =
                            resolution.lookup_idx(name).and_then(|id| resolution.original_script_defs.get(&id));
                        let kind = match original {
                            Some(Definition::Section(r)) => files[r.file.index()].symbols[r.sym.index()].sym_type(),
                            Some(Definition::Common { .. } | Definition::DiscardedCommon { .. }) => STT_OBJECT,
                            Some(Definition::Absolute { sym_type, .. } | Definition::Dynamic { sym_type, .. }) => {
                                *sym_type
                            }
                            _ => STT_NOTYPE,
                        };
                        TypeSource::Value((kind, 0, false))
                    },
                    |index| TypeSource::Assignment(index, 0),
                ),
            }
        };
        sources.push(kind);
        if let Some(previous) = &mut previous {
            previous.insert(name, index);
            if !ld_lld {
                nondefault_history |= match kind {
                    TypeSource::Value((_, visibility, _)) | TypeSource::Assignment(_, visibility) => visibility != 0,
                    TypeSource::Visiting => unreachable!("sources have not been visited"),
                };
            }
        }
    }
    // Type follows the selected source; visibility also retains constraints
    // from earlier assignments of the same name. Keep the extra graph off
    // unique-assignment, default-visibility and LLD paths.
    let history = nondefault_history.then(|| visibility::inherit(assigned, &sources, previous.as_mut().unwrap()));
    let mut path = Vec::new();
    for start in 0..sources.len() {
        let mut at = start;
        let mut value = loop {
            match sources[at] {
                TypeSource::Assignment(target, visibility) => {
                    sources[at] = TypeSource::Visiting;
                    path.push((at, visibility));
                    at = target;
                }
                TypeSource::Value(value) => break value,
                TypeSource::Visiting => break (STT_NOTYPE, 0, false),
            }
        };
        for (index, visibility) in path.drain(..).rev() {
            value.1 = bald_resolve_types::merge_visibility(value.1, visibility);
            sources[index] = TypeSource::Value(value);
        }
    }
    if let Some(history) = history {
        for (source, inherited) in sources.iter_mut().zip(history) {
            let TypeSource::Value((_, visibility, _)) = source else {
                unreachable!("every assignment type was settled")
            };
            *visibility = bald_resolve_types::merge_visibility(*visibility, inherited);
        }
    }
    sources
        .into_iter()
        .map(|source| match source {
            TypeSource::Value(value) => value,
            TypeSource::Assignment(..) | TypeSource::Visiting => {
                unreachable!("every assignment type was settled")
            }
        })
        .collect()
}

/// The symbol whose value an ld.lld expression passes on unchanged, and so
/// its type with it: lld's `ExprValue` carries the type through a bare
/// name, `ABSOLUTE(e)`, `ALIGN(e, n)` and the chosen arm of `c ? a : b`.
#[expect(clippy::wildcard_enum_match_arm)]
fn lld_value_symbol<'e>(
    expr: &'e Expr,
    condition: &dyn Fn(&Expr) -> Option<u64>,
    segment: &dyn Fn(&str) -> Option<u64>,
) -> Option<&'e [u8]> {
    match expr {
        Expr::Sym(name) => Some(name),
        Expr::Absolute(inner) | Expr::Align(Some(inner), _) => lld_value_symbol(inner, condition, segment),
        Expr::SegmentStart(name, default) if segment(name).is_none() => lld_value_symbol(default, condition, segment),
        Expr::Cond(c, a, b) => match condition(c)? {
            0 => lld_value_symbol(b, condition, segment),
            _ => lld_value_symbol(a, condition, segment),
        },
        _ => None,
    }
}

/// Every symbol an expression names, each time it names it.
#[expect(clippy::wildcard_enum_match_arm)]
fn symbols_named<'e>(expr: &'e Expr, out: &mut Vec<&'e [u8]>, condition: &dyn Fn(&Expr) -> Option<u64>) {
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
        | Expr::Align(None, a) => symbols_named(a, out, condition),
        Expr::Bin(_, a, b)
        | Expr::Max(a, b)
        | Expr::Min(a, b)
        | Expr::Align(Some(a), b)
        | Expr::DataSegmentAlign(a, b)
        | Expr::DataSegmentRelroEnd(a, b) => {
            symbols_named(a, out, condition);
            symbols_named(b, out, condition);
        }
        Expr::Chain(first, rest) => {
            symbols_named(first, out, condition);
            for (_, operand) in rest {
                symbols_named(operand, out, condition);
            }
        }
        Expr::Cond(c, a, b) => {
            // The condition chooses a value, but its symbols do not supply
            // that value's ELF type (GNU ld's assign_src follows the arm).
            match condition(c) {
                Some(0) => symbols_named(b, out, condition),
                Some(_) => symbols_named(a, out, condition),
                None => {
                    symbols_named(a, out, condition);
                    symbols_named(b, out, condition);
                }
            }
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

#[expect(clippy::wildcard_enum_match_arm)]
fn lld_base(expr: &Expr, assigned: &[u8], resolution: &Resolution<'_>, files: &[FileRef<'_>]) -> Base {
    let base = |e: &Expr| lld_base(e, assigned, resolution, files);
    let combine = |op: BinOp, a: Base, b: Base| match (op, a, b) {
        (_, Base::Unknown, _) | (_, _, Base::Unknown) => Base::Unknown,
        // ld.lld's `add`, `bitAnd`, `bitOr` and `bitXor` keep the section
        // of their relative operand (`x = f & ~15` stays in `f`'s).
        (BinOp::Add | BinOp::And | BinOp::Or | BinOp::Xor, Base::Relative(g), _)
        | (BinOp::Add | BinOp::And | BinOp::Or | BinOp::Xor, _, Base::Relative(g)) => Base::Relative(g),
        (BinOp::Sub, a, Base::Absolute) => a,
        _ => Base::Absolute,
    };
    match expr {
        Expr::Num(_) => Base::Absolute,
        Expr::Sym(name) if name != assigned => {
            let Some(global) = resolution.lookup_idx(name) else {
                return Base::Unknown;
            };
            match resolution.globals[global.index()].def {
                Definition::Section(r) if files[r.file.index()].symbols[r.sym.index()].is_abs() => Base::Absolute,
                Definition::Section(_) => Base::Relative(global),
                Definition::Absolute { .. } => Base::Absolute,
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => Base::Unknown,
            }
        }
        Expr::Neg(a) | Expr::Not(a) => match base(a) {
            Base::Unknown => Base::Unknown,
            Base::Relative(_) | Base::Absolute => Base::Absolute,
        },
        Expr::Bin(op, a, b) => combine(*op, base(a), base(b)),
        // ld.lld's `ALIGN(e, n)` aligns `e`'s value within its section;
        // its `MAX` and `MIN` compare plain addresses.
        Expr::Align(Some(a), _) => base(a),
        Expr::Max(..) | Expr::Min(..) => Base::Absolute,
        Expr::Chain(first, rest) => {
            rest.iter().fold(base(first), |acc, (op, operand)| combine(*op, acc, base(operand)))
        }
        _ => Base::Unknown,
    }
}

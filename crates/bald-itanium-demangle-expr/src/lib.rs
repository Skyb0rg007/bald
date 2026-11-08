//! The Itanium grammar's expressions, special and local names and entry
//! point, on top of `bald-itanium-demangle-parse`'s names and types: which
//! components each production makes follows GNU libiberty, so the printed
//! name matches GNU ld's.

mod expr;

use bald_itanium_demangle_ast::{Id, Kind, Tree};
use bald_itanium_demangle_parse::{Hooks, Parser, R, UnresolvedSpelling};

use expr::{expr_primary, expression};

/// Parse `name` (a whole symbol: `_Z...`, or GNU's `_GLOBAL_[._$][ID]_`
/// constructor and destructor names). Returns the tree and its root.
pub fn parse(name: &[u8]) -> Option<(Tree<'_>, Id)> {
    parse_mode(name, false)
}

pub fn parse_llvm(name: &[u8]) -> Option<(Tree<'_>, Id)> {
    parse_mode(name, true)
}

fn parse_mode(name: &[u8], llvm: bool) -> Option<(Tree<'_>, Id)> {
    match parse_attempt(name, llvm, false) {
        Ok(parsed) => Some(parsed),
        Err(Failure::Exhausted) => {
            bald_stack_work::run(16 * 1024 * 1024, || parse_attempt(name, llvm, true)).ok()?.ok()
        }
        Err(Failure::Rejected(_)) => None,
    }
}

/// Why one attempt failed.
enum Failure {
    /// The nesting budget ran out; a deeper stack may succeed.
    Exhausted,
    /// The name did not parse with the spelling the attempt ended in.
    Rejected(UnresolvedSpelling),
}

fn parse_attempt(name: &[u8], llvm: bool, deep: bool) -> Result<(Tree<'_>, Id), Failure> {
    match parse_with(name, UnresolvedSpelling::Current, llvm, deep) {
        Err(Failure::Rejected(UnresolvedSpelling::CurrentUsed)) => {
            parse_with(name, UnresolvedSpelling::Old, llvm, deep)
        }
        result => result,
    }
}

/// One attempt; a failure reports whether `sr`'s current spelling was used.
fn parse_with(
    name: &[u8],
    unresolved_spelling: UnresolvedSpelling,
    llvm: bool,
    deep: bool,
) -> Result<(Tree<'_>, Id), Failure> {
    let hooks = Hooks {
        expression,
        expr_primary,
        special_name,
        local_name: if llvm { llvm_local_name } else { local_name },
        module_name: bald_itanium_demangle_modern::module_name,
        unnamed: bald_itanium_demangle_modern::unnamed,
        argument_decl: bald_itanium_demangle_modern::argument_decl,
    };
    let mut p = Parser::new(name, unresolved_spelling, hooks);
    if deep {
        p.budget.enlarge(2048);
    }
    p.llvm = llvm;
    let root = root(&mut p);
    match root {
        Some(root) if p.pos == name.len() => Ok((p.tree, root)),
        _ => Err(if p.budget.exhausted() { Failure::Exhausted } else { Failure::Rejected(p.unresolved_spelling) }),
    }
}

fn root(p: &mut Parser<'_>) -> R<Id> {
    let name = p.tree.input;
    if name.starts_with(b"_Z") {
        return mangled_name(p, true);
    }
    if !(name.len() > 10
        && name.starts_with(b"_GLOBAL_")
        && matches!(name[8], b'.' | b'_' | b'$')
        && matches!(name[9], b'D' | b'I')
        && name[10] == b'_')
    {
        return None;
    }
    let kind = if name[9] == b'I' { Kind::GlobalConstructors } else { Kind::GlobalDestructors };
    p.pos = 11;
    let inner = if p.rest().starts_with(b"_Z") {
        mangled_name(p, false)?
    } else {
        let start = p.pos;
        if start == name.len() {
            return None;
        }
        p.pos = name.len();
        p.name_from(start, name.len() - start)
    };
    Some(p.tree.add(kind, Some(inner), None))
}

pub(crate) fn mangled_name(p: &mut Parser<'_>, top_level: bool) -> R<Id> {
    // A nested `L_Z...E` literal may drop the underscore (old G++).
    if !p.check(b'_') && top_level {
        return None;
    }
    if !p.check(b'Z') {
        return None;
    }
    let mut encoding = p.encoding(top_level)?;
    if top_level {
        if p.llvm && p.peek() == b'.' {
            return Some(clone_suffix(p, encoding));
        }
        while p.peek() == b'.'
            && (p.peek_next().is_ascii_lowercase() || p.peek_next() == b'_' || p.peek_next().is_ascii_digit())
        {
            encoding = clone_suffix(p, encoding);
        }
    }
    Some(encoding)
}

fn clone_suffix(p: &mut Parser<'_>, encoding: Id) -> Id {
    let input = p.tree.input;
    let start = p.pos;
    if p.llvm {
        p.pos = input.len();
        let suffix = p.name_from(start, input.len() - start);
        return p.add(Kind::Clone, Some(encoding), Some(suffix));
    }
    let mut end = start;
    let at = |i: usize| input.get(i).copied().unwrap_or(0);
    if at(end) == b'.' && (at(end + 1).is_ascii_lowercase() || at(end + 1).is_ascii_digit() || at(end + 1) == b'_') {
        end += 2;
        while at(end).is_ascii_lowercase() || at(end).is_ascii_digit() || at(end) == b'_' {
            end += 1;
        }
    }
    while at(end) == b'.' && at(end + 1).is_ascii_digit() {
        end += 2;
        while at(end).is_ascii_digit() {
            end += 1;
        }
    }
    p.pos = end;
    let suffix = p.name_from(start, end - start);
    p.add(Kind::Clone, Some(encoding), Some(suffix))
}

/// `Z <encoding> E <entity> [<discriminator>]`: a name local to a
/// function.
fn local_name(p: &mut Parser<'_>) -> R<Id> {
    local_name_with(p, false)
}
fn llvm_local_name(p: &mut Parser<'_>) -> R<Id> {
    local_name_with(p, true)
}
fn local_name_with(p: &mut Parser<'_>, llvm: bool) -> R<Id> {
    if !p.check(b'Z') {
        return None;
    }
    let function = p.encoding(false)?;
    if !p.check(b'E') {
        return None;
    }
    let levels = llvm.then(|| std::mem::take(&mut p.context.levels));
    let name = if p.peek() == b's' {
        p.pos += 1;
        p.discriminator()?;
        p.static_name(Kind::Name, "string literal")
    } else {
        let mut default_arg = None;
        if p.check(b'd') {
            default_arg = Some(p.compact_number()?);
        }
        let name = p.name()?;
        if !matches!(p.tree.kind(name), Kind::Lambda | Kind::UnnamedType) {
            p.discriminator()?;
        }
        match default_arg {
            Some(num) if !llvm => p.numbered(Kind::DefaultArg, Some(name), num),
            _ => name,
        }
    };
    if let Some(levels) = levels {
        p.context.levels = levels;
    }
    // The function's return type would read as the local entity's.
    if !llvm
        && p.tree.kind(function) == Kind::TypedName
        && let Some(ft) = p.tree.right(function)
        && p.tree.kind(ft) == Kind::FunctionType
    {
        p.tree.node_mut(ft).left = None;
    }
    Some(p.add(Kind::LocalName, Some(function), Some(name)))
}

fn special_name(p: &mut Parser<'_>) -> R<Id> {
    let (kind, c) = (p.bump(), p.bump());
    let unary = |p: &mut Parser<'_>, kind: Kind, operand: R<Id>| Some(p.add(kind, Some(operand?), None));
    match (kind, c) {
        (b'T', b'V') => {
            let t = p.ty();
            unary(p, Kind::Vtable, t)
        }
        (b'T', b'T') => {
            let t = p.ty();
            unary(p, Kind::Vtt, t)
        }
        (b'T', b'I') => {
            let t = p.ty();
            unary(p, Kind::Typeinfo, t)
        }
        (b'T', b'S') => {
            let t = p.ty();
            unary(p, Kind::TypeinfoName, t)
        }
        // LLVM has no `TF` special name.
        (b'T', b'F') if !p.llvm => {
            let t = p.ty();
            unary(p, Kind::TypeinfoFn, t)
        }
        // LLVM has no `TJ` special name.
        (b'T', b'J') if !p.llvm => {
            let t = p.ty();
            unary(p, Kind::JavaClass, t)
        }
        (b'T', b'h') => {
            call_offset(p, b'h')?;
            let e = p.encoding(false);
            unary(p, Kind::Thunk, e)
        }
        (b'T', b'v') => {
            call_offset(p, b'v')?;
            let e = p.encoding(false);
            unary(p, Kind::VirtualThunk, e)
        }
        (b'T', b'c') => {
            call_offset(p, 0)?;
            call_offset(p, 0)?;
            let e = p.encoding(false);
            unary(p, Kind::CovariantThunk, e)
        }
        (b'T', b'C') => {
            let derived = p.ty()?;
            if p.number()? < 0 || !p.check(b'_') {
                return None;
            }
            let base = p.ty()?;
            Some(p.add(Kind::ConstructionVtable, Some(base), Some(derived)))
        }
        (b'T', b'H') => {
            let n = p.name();
            unary(p, Kind::TlsInit, n)
        }
        (b'T', b'W') => {
            let n = p.name();
            unary(p, Kind::TlsWrapper, n)
        }
        (b'T', b'A') => {
            let a = p.template_arg();
            unary(p, Kind::TparmObj, a)
        }
        (b'G', b'V') => {
            let n = p.name();
            unary(p, Kind::Guard, n)
        }
        // LLVM reads `GR <name> [<seq-id>] _` and names no temporary's number.
        (b'G', b'R') if p.llvm => {
            let name = p.name();
            let numbered = p.peek().is_ascii_digit() || p.peek().is_ascii_uppercase();
            while p.peek().is_ascii_digit() || p.peek().is_ascii_uppercase() {
                p.bump();
            }
            if !p.check(b'_') && numbered {
                return None;
            }
            unary(p, Kind::Reftemp, name)
        }
        (b'G', b'R') => {
            let name = p.name()?;
            let n = p.number()?;
            let number = p.numbered(Kind::Number, None, n);
            Some(p.add(Kind::Reftemp, Some(name), Some(number)))
        }
        (b'G', b'I') => {
            let module = bald_itanium_demangle_modern::module_name(p, None)?;
            unary(p, Kind::ModuleInit, module)
        }
        (b'G', b'A') => {
            let e = p.encoding(false);
            unary(p, Kind::HiddenAlias, e)
        }
        (b'G', b'T') => {
            let kind = if p.bump() == b'n' { Kind::NonTransactionClone } else { Kind::TransactionClone };
            let e = p.encoding(false);
            unary(p, kind, e)
        }
        _ => None,
    }
}

fn call_offset(p: &mut Parser<'_>, c: u8) -> R<()> {
    let c = if c == 0 { p.bump() } else { c };
    match c {
        b'h' => {
            p.number()?;
        }
        b'v' => {
            p.number()?;
            if !p.check(b'_') {
                return None;
            }
            p.number()?;
        }
        _ => return None,
    }
    p.check(b'_').then_some(())
}

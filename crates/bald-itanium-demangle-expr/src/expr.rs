//! Expressions: template arguments, `decltype`, array bounds and literals.

use bald_itanium_demangle_ast::{Id, Kind, NULLPTR, operator_info};
use bald_itanium_demangle_parse::{Parser, R, UnresolvedSpelling};

use crate::mangled_name;

pub(crate) fn expression(p: &mut Parser<'_>) -> R<Id> {
    let was_expression = p.is_expression;
    p.is_expression = true;
    let ret = expression_1(p);
    p.is_expression = was_expression;
    ret
}

pub(crate) fn expression_1(p: &mut Parser<'_>) -> R<Id> {
    p.enter()?;
    let result = expression_2(p);
    p.leave(result)
}

/// `fp`'s `[T | <CV-qualifiers> [<number>] _]`; GNU reads no qualifiers.
fn function_param(p: &mut Parser<'_>, qualified: bool) -> R<Id> {
    let index = if p.check(b'T') {
        0
    } else {
        while qualified && matches!(p.peek(), b'r' | b'V' | b'K') {
            p.bump();
        }
        p.compact_number()?.checked_add(1)?
    };
    Some(p.numbered(Kind::FunctionParam, None, index))
}

fn expression_2(p: &mut Parser<'_>) -> R<Id> {
    let (c, next) = (p.peek(), p.peek_next());
    match (c, next) {
        (b'L', _) => expr_primary(p),
        (b'r', b'q') if p.llvm => {
            p.pos += 2;
            bald_itanium_demangle_modern::requires_expression(p)
        }
        (b's', b'o') if p.llvm => subobject(p),
        (b'd', b'n') if p.llvm => destructor(p),
        (b'T', _) => p.template_param(),
        (b's', b'r') => unresolved_name(p),
        (b's', b'p') => {
            p.pos += 2;
            let e = expression_1(p)?;
            Some(p.add(Kind::PackExpansion, Some(e), None))
        }
        // LLVM also reads an enclosing function's parameter, `fL <level> p`,
        // and the parameter's own qualifiers.
        (b'f', b'L') if p.llvm && p.tree.input.get(p.pos + 2).is_some_and(u8::is_ascii_digit) => {
            p.pos += 2;
            if !p.peek().is_ascii_digit() {
                return None;
            }
            p.number()?;
            (p.check(b'p') && p.peek() != b'T').then_some(())?;
            function_param(p, true)
        }
        (b'f', b'p') => {
            p.pos += 2;
            function_param(p, p.llvm)
        }
        (b'0'..=b'9', _) | (b'o', b'n') => {
            if c == b'o' {
                p.pos += 2;
            }
            let name = p.unqualified_name(None)?;
            if p.peek() == b'I' {
                let args = p.template_args()?;
                return Some(p.add(Kind::Template, Some(name), Some(args)));
            }
            Some(name)
        }
        (b'u', _) => {
            p.pos += 1;
            let name = p.source_name()?;
            let args = p.template_args_1()?;
            Some(p.add(Kind::VendorExpr, Some(name), Some(args)))
        }
        (b'i' | b't', b'l') => {
            p.pos += 2;
            let ty = if c == b't' {
                let ty = p.ty();
                if p.llvm { Some(ty?) } else { ty }
            } else {
                None
            };
            if p.peek() == 0 || p.peek_next() == 0 {
                return None;
            }
            let list = exprlist(p, b'E')?;
            Some(p.add(Kind::InitializerList, ty, Some(list)))
        }
        _ => operator_expression(p),
    }
}

/// `sr`: `A::x` was once `sr1A1x` and is now `sr1AE1x`. The new
/// spelling is tried first; [`crate::parse`] retries with the old one if
/// the name then fails to parse, as libiberty does.
fn unresolved_name(p: &mut Parser<'_>) -> R<Id> {
    p.pos += 2;
    if p.llvm {
        return llvm_unresolved_name(p);
    }
    let c = p.peek();
    let scope = if !p.llvm
        && p.unresolved_spelling != UnresolvedSpelling::Old
        && (c.is_ascii_digit() || c.is_ascii_lowercase() || matches!(c, b'C' | b'U' | b'L'))
    {
        p.unresolved_spelling = UnresolvedSpelling::CurrentUsed;
        // libiberty goes on without a scope when the prefix fails.
        let prefix = p.prefix(false);
        p.check(b'E');
        prefix
    } else {
        p.ty()
    };
    let mut name = p.unqualified_name(scope)?;
    if p.peek() == b'I' {
        let args = p.template_args()?;
        name = p.add(Kind::Template, Some(name), Some(args));
    }
    Some(name)
}

// LLVM's unresolved qualifiers are simple-ids, not substitutable types.
fn llvm_unresolved_name(p: &mut Parser<'_>) -> R<Id> {
    let nested = p.check(b'N');
    let mut scope = None;
    if nested || !p.peek().is_ascii_digit() {
        let saved = p.try_template_args;
        if matches!(p.peek(), b'T' | b'S') {
            p.try_template_args = false;
        }
        if !matches!(p.peek(), b'T' | b'S') && !(p.peek() == b'D' && matches!(p.peek_next(), b't' | b'T')) {
            return None;
        }
        let ty = p.ty();
        p.try_template_args = saved;
        scope = Some(ty?);
        if p.peek() == b'I' {
            let args = p.template_args()?;
            scope = Some(p.add(Kind::Template, scope, Some(args)));
        }
    }
    if nested || scope.is_none() {
        while !p.check(b'E') {
            let mut part = p.source_name()?;
            if p.peek() == b'I' {
                let args = p.template_args()?;
                part = p.add(Kind::Template, Some(part), Some(args));
            }
            scope = Some(match scope {
                Some(parent) => p.add(Kind::QualName, Some(parent), Some(part)),
                None => part,
            });
        }
    }
    if p.peek() == b'o' && p.peek_next() == b'n' {
        p.pos += 2;
    }
    let mut name = unresolved_base(p)?;
    if p.peek() == b'I' {
        let args = p.template_args()?;
        name = p.add(Kind::Template, Some(name), Some(args));
    }
    Some(p.add(Kind::QualName, scope, Some(name)))
}

#[expect(clippy::wildcard_enum_match_arm)]
fn operator_expression(p: &mut Parser<'_>) -> R<Id> {
    let op = p.operator_name()?;
    let node = *p.tree.node(op);
    let code = (node.kind == Kind::Operator).then(|| operator_info(node.num).0);
    if code == Some("st") || (p.llvm && matches!(code, Some("at" | "ti"))) {
        let ty = p.ty()?;
        return Some(p.add(Kind::Unary, Some(op), Some(ty)));
    }
    let args = match node.kind {
        Kind::Operator => operator_info(node.num).2,
        Kind::ExtendedOperator => node.num as u8,
        Kind::Cast => 1,
        _ => return None,
    };
    match args {
        0 => Some(p.add(Kind::Nullary, Some(op), None)),
        1 => {
            // pp_ and mm_ are the prefix spellings.
            let suffix = matches!(code, Some("pp" | "mm")) && !p.check(b'_');
            let operand = if node.kind == Kind::Cast && p.check(b'_') {
                exprlist(p, b'E')?
            } else if code == Some("sP") {
                p.template_args_1()?
            } else {
                expression_1(p)?
            };
            let operand = if suffix { p.add(Kind::BinaryArgs, Some(operand), Some(operand)) } else { operand };
            Some(p.add(Kind::Unary, Some(op), Some(operand)))
        }
        2 => {
            let code = code?;
            let left = if matches!(code, "dc" | "sc" | "cc" | "rc") {
                p.ty()?
            } else if code.starts_with('f') {
                p.operator_name()?
            } else if code == "di" {
                p.unqualified_name(None)?
            } else {
                expression_1(p)?
            };
            let right = if code == "cl" {
                exprlist(p, b'E')?
            } else if matches!(code, "dt" | "pt") {
                let (c, next) = (p.peek(), p.peek_next());
                if (c == b'g' && next == b's') || (c == b's' && next == b'r') {
                    expression_1(p)?
                } else {
                    let mut name = unresolved_base(p)?;
                    if p.peek() == b'I' {
                        let args = p.template_args()?;
                        name = p.add(Kind::Template, Some(name), Some(args));
                    }
                    name
                }
            } else {
                expression_1(p)?
            };
            let args = p.add(Kind::BinaryArgs, Some(left), Some(right));
            Some(p.add(Kind::Binary, Some(op), Some(args)))
        }
        3 => {
            let code = code?;
            let (first, second, third);
            if matches!(code, "qu" | "dX") {
                first = Some(expression_1(p)?);
                second = Some(expression_1(p)?);
                third = Some(expression_1(p)?);
            } else if code.starts_with('f') {
                first = Some(p.operator_name()?);
                second = Some(expression_1(p)?);
                third = Some(expression_1(p)?);
            } else if matches!(code, "nw" | "na") {
                first = Some(exprlist(p, b'_')?);
                second = Some(p.ty()?);
                third = if p.check(b'E') {
                    None
                } else if p.peek() == b'p' && p.peek_next() == b'i' {
                    p.pos += 2;
                    Some(exprlist(p, b'E')?)
                } else if p.peek() == b'i' && p.peek_next() == b'l' {
                    Some(expression_1(p)?)
                } else {
                    return None;
                };
            } else {
                return None;
            }
            let arg2 = p.add(Kind::TrinaryArg2, second, third);
            let arg1 = p.add(Kind::TrinaryArg1, first, Some(arg2));
            Some(p.add(Kind::Trinary, Some(op), Some(arg1)))
        }
        _ => None,
    }
}

fn exprlist(p: &mut Parser<'_>, terminator: u8) -> R<Id> {
    if p.check(terminator) {
        return Some(p.add(Kind::ArgList, None, None));
    }
    let mut items = Vec::new();
    loop {
        items.push(expression_1(p)?);
        if p.check(terminator) {
            break;
        }
    }
    Some(p.list(Kind::ArgList, items))
}

pub(crate) fn expr_primary(p: &mut Parser<'_>) -> R<Id> {
    if !p.check(b'L') {
        return None;
    }
    if p.llvm && p.peek() == b'Z' {
        return None;
    }
    let ret = if matches!(p.peek(), b'_' | b'Z') {
        mangled_name(p, false)?
    } else {
        let ty = p.ty()?;
        let node = *p.tree.node(ty);
        if p.llvm && node.kind == Kind::ArrayType && p.check(b'E') {
            return Some(p.add(Kind::StringLiteral, Some(ty), None));
        }
        if p.llvm && node.kind == Kind::Builtin && node.num == NULLPTR {
            p.check(b'0');
            if !p.check(b'E') {
                return None;
            }
            return Some(p.static_name(Kind::Name, "nullptr"));
        }
        if node.kind == Kind::Builtin && node.num == NULLPTR && p.check(b'E') {
            return Some(if p.llvm { p.static_name(Kind::Name, "nullptr") } else { ty });
        }
        let kind = if p.check(b'n') { Kind::LiteralNeg } else { Kind::Literal };
        let start = p.pos;
        while p.peek() != b'E' {
            if p.peek() == 0 {
                return None;
            }
            p.pos += 1;
        }
        if p.pos == start {
            return None;
        }
        if p.llvm && node.kind == Kind::Builtin && matches!(node.num, 3..=5) {
            let length = match node.num {
                3 => 16,
                4 => 20,
                _ => 8,
            };
            if kind == Kind::LiteralNeg
                || p.pos - start != length
                || !p.tree.input[start..p.pos].iter().all(u8::is_ascii_hexdigit)
            {
                return None;
            }
        }
        let value = p.name_from(start, p.pos - start);
        p.add(kind, Some(ty), Some(value))
    };
    p.check(b'E').then_some(ret)
}

fn unresolved_base(p: &mut Parser<'_>) -> R<Id> {
    if p.llvm && p.peek() == b'd' && p.peek_next() == b'n' { destructor(p) } else { p.unqualified_name(None) }
}
fn destructor(p: &mut Parser<'_>) -> R<Id> {
    p.pos += 2;
    let ty = if p.peek().is_ascii_digit() { p.source_name()? } else { p.ty()? };
    Some(p.add(Kind::Dtor, Some(ty), None))
}
fn subobject(p: &mut Parser<'_>) -> R<Id> {
    p.pos += 2;
    let ty = p.ty()?;
    let value = expression_1(p)?;
    let offset = if p.peek().is_ascii_digit() || p.peek() == b'n' { p.number()? } else { 0 };
    while p.check(b'_') {
        if p.peek().is_ascii_digit() {
            p.number()?;
        }
    }
    p.check(b'p');
    if !p.check(b'E') {
        return None;
    }
    let id = p.add(Kind::Subobject, Some(ty), Some(value));
    p.tree.node_mut(id).num = offset;
    Some(id)
}

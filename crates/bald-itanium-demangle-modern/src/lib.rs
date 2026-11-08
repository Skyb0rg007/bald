//! The C++20 additions to the Itanium grammar, as GCC 14's libiberty
//! demangles them: module attachment (`f@M`, `initializer for module M`),
//! requires-clauses, and generic lambdas' template heads. Parsing is reached
//! through `bald-itanium-demangle-parse`'s hooks and printing through the
//! printer's expression hook.

use bald_itanium_demangle_ast::{Id, Kind};
use bald_itanium_demangle_parse::{Parser, R};
use bald_itanium_demangle_print::Printer;

/// `W [P] <source-name>`, repeated: the module `module` is in, if any,
/// dotted on. Each step is a substitution candidate.
pub fn module_name(p: &mut Parser<'_>, mut module: Option<Id>) -> R<Option<Id>> {
    while p.check(b'W') {
        let kind = if p.check(b'P') { Kind::ModulePartition } else { Kind::ModuleName };
        let name = p.source_name()?;
        let id = p.add(kind, module, Some(name));
        p.add_substitution(id);
        module = Some(id);
    }
    Some(module)
}

/// `Ut [<number>] _`, an unnamed type, or
/// `Ul [<template-head>] <lambda-sig> E [<number>] _`, a closure type.
pub fn unnamed(p: &mut Parser<'_>) -> R<Id> {
    let kind = p.peek_next();
    if !matches!(kind, b'l' | b't') {
        return None;
    }
    p.pos += 2;
    if kind == b't' {
        let num = p.compact_number()?;
        let ret = p.numbered(Kind::UnnamedType, None, num);
        if !p.llvm {
            p.add_substitution(ret);
        }
        return Some(ret);
    }
    let saved_lambda = p.context.lambda;
    if p.llvm && p.tagging {
        p.context.levels.clear();
    }
    let saved_levels = p.context.levels.len();
    if p.llvm {
        p.context.lambda = Some(saved_levels);
        p.context.levels.push(Some(Vec::new()));
    }
    let head = template_head(p, true)?;
    if p.llvm && head.is_none() {
        p.context.levels.pop();
    }
    let before = if p.llvm && p.check(b'Q') { Some(constraint(p)?) } else { None };
    let mut params = p.parmlist()?;
    let after = if p.llvm && p.check(b'Q') { Some(constraint(p)?) } else { None };
    if p.llvm {
        p.context.levels.truncate(saved_levels);
        p.context.lambda = saved_lambda;
    }
    if let Some(head) = head {
        p.tree.node_mut(head).right = Some(params);
        params = head;
    }
    if !p.check(b'E') {
        return None;
    }
    let num = p.compact_number()?;
    // Unlike an unnamed type, a closure type is a candidate only as the
    // name it ends.
    let id = p.numbered(Kind::Lambda, Some(params), num);
    if before.is_some() || after.is_some() {
        p.tree.node_mut(id).right = Some(p.add(Kind::BinaryArgs, before, after));
    }
    Some(id)
}

fn constraint(p: &mut Parser<'_>) -> R<Id> {
    let hold = p.context.incomplete;
    p.context.incomplete = true;
    let result = p.expression();
    p.context.incomplete = hold;
    result
}

/// `<template-parm>*`, if any: `None` for a malformed one.
fn template_head(p: &mut Parser<'_>, register: bool) -> R<Option<Id>> {
    let mut parms = Vec::new();
    while let Some(parm) = template_parm(p, register)? {
        parms.push(parm);
    }
    let Some(&first) = parms.first() else {
        return Some(None);
    };
    for pair in parms.windows(2) {
        p.tree.node_mut(pair[0]).right = Some(pair[1]);
    }
    Some(Some(p.add(Kind::TemplateHead, Some(first), None)))
}

/// `Ty`, `Tn <type>`, `Tt <template-head> E` or `Tp <template-parm>`:
/// `Some(None)` when the next thing is not one, `None` when it is malformed.
fn template_parm(p: &mut Parser<'_>, register: bool) -> R<Option<Id>> {
    if p.peek() != b'T' || !matches!(p.peek_next(), b'y' | b'n' | b't' | b'p' | b'k') {
        return Some(None);
    }
    p.enter()?;
    let result = template_parm_inner(p, register);
    p.leave(result)
}

fn template_parm_inner(p: &mut Parser<'_>, register: bool) -> R<Option<Id>> {
    p.pos += 1;
    let marker = p.bump();
    if marker == b'p' {
        let child = template_parm(p, register)??;
        if p.llvm
            && let Some(mut name) = p.tree.left(child)
        {
            if p.tree.kind(name) == Kind::TypedName {
                name = p.tree.left(name)?;
            }
            if p.tree.kind(name) == Kind::SyntheticParam {
                p.tree.node_mut(name).kind = Kind::SyntheticParamPack;
            }
        }
        return Some(Some(p.add(Kind::TemplatePackParm, Some(child), None)));
    }
    let kind = match marker {
        b'y' | b'k' => Kind::TemplateTypeParm,
        b'n' => Kind::TemplateNonTypeParm,
        b't' => Kind::TemplateTemplateParm,
        _ => return None,
    };
    if marker == b'k' {
        if !p.llvm {
            return None;
        }
        let hold = p.context.incomplete;
        p.context.incomplete = true;
        let tagging = std::mem::replace(&mut p.tagging, false);
        let constraint = p.name();
        p.tagging = tagging;
        p.context.incomplete = hold;
        constraint?;
    }
    let name = if p.llvm { Some(p.context.synthetic(&mut p.tree, kind, register)) } else { None };
    let inner = match marker {
        b'n' => {
            let ty = p.ty()?;
            Some(if let Some(name) = name { p.add(Kind::TypedName, Some(name), Some(ty)) } else { ty })
        }
        b't' => {
            let levels = p.context.levels.len();
            if p.llvm {
                p.context.levels.push(Some(Vec::new()));
            }
            let head = template_head(p, p.llvm)??;
            p.context.levels.truncate(levels);
            if !p.check(b'E') {
                return None;
            }
            Some(head)
        }
        _ => name,
    };
    let id = p.add(kind, inner, None);
    if let Some(name) = name {
        p.tree.node_mut(id).num = p.tree.node(name).num;
        p.tree.node_mut(id).text = p.tree.node(name).text;
    }
    Some(Some(id))
}

/// Print one of this crate's components; anything else fails.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn print(p: &mut Printer<'_, '_>, id: Id) {
    let node = *p.tree.node(id);
    match node.kind {
        Kind::RequiresExpr => {
            p.s("requires { ");
            let mut list = node.left;
            while let Some(item) = list {
                p.comp(p.left(item));
                p.s("; ");
                list = p.right(item);
            }
            p.c(b'}');
        }
        Kind::ExprRequirement => {
            p.c(b'{');
            p.comp(node.left);
            p.c(b'}');
            if node.num != 0 {
                p.s(" noexcept");
            }
            if node.right.is_some() {
                p.s(" -> ");
                p.comp(node.right);
            }
        }
        Kind::TypeRequirement => {
            p.s("typename ");
            p.comp(node.left);
        }
        Kind::NestedRequirement => {
            p.s("requires ");
            p.comp(node.left);
        }
        Kind::StringLiteral => {
            p.s("\"<");
            p.comp(node.left);
            p.s(">\"");
        }
        Kind::Subobject => {
            p.comp(node.right);
            p.s(".<");
            p.comp(node.left);
            p.s(" at offset ");
            p.num(node.num);
            p.c(b'>');
        }
        Kind::ModuleEntity => {
            p.comp(node.left);
            p.c(b'@');
            p.comp(node.right);
        }
        Kind::ModuleName | Kind::ModulePartition => {
            if node.left.is_some() {
                p.comp(node.left);
            }
            if node.kind == Kind::ModulePartition {
                p.c(b':');
            } else if node.left.is_some() {
                p.c(b'.');
            }
            p.comp(node.right);
        }
        Kind::ModuleInit => {
            p.s("initializer for module ");
            p.comp(node.left);
        }
        Kind::Constraints => {
            p.comp(node.left);
            p.s(" requires ");
            p.comp(node.right);
        }
        Kind::TemplateHead => {
            p.c(b'<');
            let mut parm = node.left;
            while let Some(id) = parm {
                if parm != node.left {
                    p.s(", ");
                }
                p.comp(Some(id));
                parm = p.right(id);
            }
            p.c(b'>');
        }
        Kind::SyntheticParam | Kind::SyntheticParamPack => {
            if node.kind == Kind::SyntheticParamPack {
                p.s("...");
            }
            if let bald_itanium_demangle_ast::Text::Static(text) = node.text {
                p.s(text);
            } else {
                p.fail();
            }
            if node.num > 0 {
                p.num(node.num - 1);
            }
        }
        Kind::BitInt => {
            if node.num != 0 {
                p.s("unsigned ");
            }
            p.s("_BitInt(");
            p.comp(node.left);
            p.c(b')');
        }
        Kind::TemplateTypeParm => {
            p.s("typename");
            if p.is_llvm() {
                p.c(b' ');
                p.comp(node.left);
            }
        }
        Kind::TemplateNonTypeParm => p.comp(node.left),
        Kind::TemplateTemplateParm => {
            p.s("template");
            p.comp(node.left);
            p.s(if p.is_llvm() { " typename " } else { " class" });
            if p.is_llvm() {
                if let bald_itanium_demangle_ast::Text::Static(text) = node.text {
                    p.s(text);
                }
                if node.num > 0 {
                    p.num(node.num - 1);
                }
            }
        }
        Kind::TemplatePackParm => {
            p.comp(node.left);
            if !p.is_llvm() {
                p.s("...");
            }
        }
        _ => p.fail(),
    }
}

/// LLVM's template argument declaration precedes its instantiated value.
pub fn argument_decl(p: &mut Parser<'_>) -> R<Id> {
    let decl = template_parm(p, false)??;
    let arg = p.template_arg()?;
    Some(if p.tree.kind(decl) == Kind::TemplatePackParm { p.add(Kind::VendorType, Some(arg), None) } else { arg })
}

/// The requirements in an LLVM requires-expression, terminated by `E`.
pub fn requires_expression(p: &mut Parser<'_>) -> R<Id> {
    let mut requirements = Vec::new();
    while !p.check(b'E') {
        let kind = p.bump();
        let id = match kind {
            b'X' => {
                let expr = p.expression()?;
                let noexcept = p.check(b'N');
                let constraint = if p.check(b'R') { Some(p.name()?) } else { None };
                let id = p.add(Kind::ExprRequirement, Some(expr), constraint);
                p.tree.node_mut(id).num = i64::from(noexcept);
                id
            }
            b'T' => {
                let ty = p.ty()?;
                p.add(Kind::TypeRequirement, Some(ty), None)
            }
            b'Q' => {
                let expr = p.expression()?;
                p.add(Kind::NestedRequirement, Some(expr), None)
            }
            _ => return None,
        };
        requirements.push(id);
    }
    let list = if requirements.is_empty() { None } else { Some(p.list(Kind::ArgList, requirements)) };
    Some(p.add(Kind::RequiresExpr, list, None))
}

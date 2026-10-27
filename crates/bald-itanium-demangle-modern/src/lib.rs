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
        let kind = if p.check(b'P') {
            Kind::ModulePartition
        } else {
            Kind::ModuleName
        };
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
        p.add_substitution(ret);
        return Some(ret);
    }
    let head = template_head(p)?;
    let mut params = p.parmlist()?;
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
    Some(p.numbered(Kind::Lambda, Some(params), num))
}

/// `<template-parm>*`, if any: `None` for a malformed one.
fn template_head(p: &mut Parser<'_>) -> R<Option<Id>> {
    let mut parms = Vec::new();
    while let Some(parm) = template_parm(p)? {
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
fn template_parm(p: &mut Parser<'_>) -> R<Option<Id>> {
    if p.peek() != b'T' || !matches!(p.peek_next(), b'y' | b'n' | b't' | b'p') {
        return Some(None);
    }
    p.enter()?;
    let result = template_parm_inner(p);
    p.leave(result)
}

fn template_parm_inner(p: &mut Parser<'_>) -> R<Option<Id>> {
    p.pos += 1;
    let (kind, inner) = match p.bump() {
        b'y' => (Kind::TemplateTypeParm, None),
        b'n' => (Kind::TemplateNonTypeParm, Some(p.ty()?)),
        b't' => {
            let head = template_head(p)??;
            if !p.check(b'E') {
                return None;
            }
            (Kind::TemplateTemplateParm, Some(head))
        }
        _ => (Kind::TemplatePackParm, Some(template_parm(p)??)),
    };
    Some(Some(p.add(kind, inner, None)))
}

/// Print one of this crate's components; anything else fails.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn print(p: &mut Printer<'_, '_>, id: Id) {
    let node = *p.tree.node(id);
    match node.kind {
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
        Kind::TemplateTypeParm => p.s("typename"),
        Kind::TemplateNonTypeParm => p.comp(node.left),
        Kind::TemplateTemplateParm => {
            p.s("template");
            p.comp(node.left);
            p.s(" class");
        }
        Kind::TemplatePackParm => {
            p.comp(node.left);
            p.s("...");
        }
        _ => p.fail(),
    }
}

/// LLVM's template argument declaration precedes its instantiated value.
pub fn argument_decl(p: &mut Parser<'_>) -> R<Id> {
    template_parm(p)??;
    p.template_arg()
}

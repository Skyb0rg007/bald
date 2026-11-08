//! Expressions, literals and pack expansions.

use bald_itanium_demangle_ast::{Id, Kind, LiteralStyle, operator_info};
use bald_itanium_demangle_print::Printer;

/// The operator's code, when `op` is a table operator.
fn op_code(p: &Printer<'_, '_>, op: Id) -> Option<&'static str> {
    let node = p.tree.node(op);
    (node.kind == Kind::Operator).then(|| operator_info(node.num).0)
}

fn expr_op(p: &mut Printer<'_, '_>, op: Id) {
    match op_code(p, op) {
        Some(_) => {
            let (_, name, _) = operator_info(p.tree.node(op).num);
            p.s(name);
        }
        None => p.comp(Some(op)),
    }
}

fn subexpr(p: &mut Printer<'_, '_>, id: Option<Id>) {
    let simple = id.is_some_and(|id| {
        matches!(p.kind(id), Kind::Name | Kind::QualName | Kind::InitializerList | Kind::FunctionParam)
    });
    if !simple {
        p.c(b'(');
    }
    p.comp(id);
    if !simple {
        p.c(b')');
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
pub(crate) fn expression(p: &mut Printer<'_, '_>, id: Id) {
    if p.is_llvm() && crate::llvm_expr::print(p, id) {
        return;
    }
    let node = *p.tree.node(id);
    match node.kind {
        Kind::Nullary => expr_op(p, node.left.unwrap_or(id)),
        Kind::Unary => unary(p, id),
        Kind::Binary => binary(p, id),
        Kind::Trinary => trinary(p, id),
        Kind::Literal | Kind::LiteralNeg => literal(p, id),
        Kind::PackExpansion => {
            let pack = if p.in_lambda() && !p.is_llvm() { None } else { find_pack(p, node.left) };
            match pack {
                None => {
                    if p.is_llvm() {
                        p.comp(node.left);
                    } else {
                        subexpr(p, node.left);
                    }
                    p.s("...");
                }
                Some(pack) => {
                    // libiberty leaves the index at the pack's last
                    // element, where later parameters then index it.
                    let len = pack_length(p, pack);
                    for i in 0..len {
                        if i > 0 {
                            p.s(", ");
                        }
                        p.with_pack_index(i);
                        p.comp(node.left);
                    }
                }
            }
        }
        Kind::VendorExpr => {
            p.comp(node.left);
            p.c(b'(');
            p.comp(node.right);
            p.c(b')');
        }
        Kind::FunctionParam => {
            if node.num == 0 {
                p.s("this");
            } else if p.is_llvm() {
                // LLVM spells the parameter as mangled: `fp_` is `fp`, `fp0_` `fp0`.
                p.s("fp");
                if node.num > 1 {
                    p.num(node.num - 2);
                }
            } else {
                p.s("{parm#");
                p.num(node.num);
                p.c(b'}');
            }
        }
        _ => bald_itanium_demangle_modern::print(p, id),
    }
}

fn unary(p: &mut Printer<'_, '_>, id: Id) {
    let (Some(op), Some(mut operand)) = (p.left(id), p.right(id)) else {
        return p.fail();
    };
    let code = op_code(p, op);
    if code.is_some() {
        // The address of a function prints without its parameters.
        if !p.is_llvm()
            && code == Some("ad")
            && p.kind(operand) == Kind::TypedName
            && p.left(operand).is_some_and(|l| p.kind(l) == Kind::QualName)
            && p.right(operand).is_some_and(|r| p.kind(r) == Kind::FunctionType)
        {
            operand = p.left(operand).expect("checked");
        }
        if p.kind(operand) == Kind::BinaryArgs {
            // A suffix operator.
            subexpr(p, p.left(operand));
            expr_op(p, op);
            return;
        }
    }
    if code == Some("sZ") {
        let len = find_pack(p, Some(operand)).map_or(0, |pack| pack_length(p, pack));
        p.num(len);
        return;
    }
    if code == Some("sP") {
        let len = args_length(p, operand);
        p.num(len);
        return;
    }
    if p.kind(op) == Kind::Cast {
        p.c(b'(');
        p.comp(p.left(op));
        p.c(b')');
    } else {
        expr_op(p, op);
    }
    match code {
        Some("gs") => p.comp(Some(operand)),
        Some("ad") if p.is_llvm() => p.comp(Some(operand)),
        Some("st" | "nx") => {
            p.c(b'(');
            p.comp(Some(operand));
            p.c(b')');
        }
        _ => subexpr(p, Some(operand)),
    }
}

fn binary(p: &mut Printer<'_, '_>, id: Id) {
    let (Some(op), Some(args)) = (p.left(id), p.right(id)) else {
        return p.fail();
    };
    if p.kind(args) != Kind::BinaryArgs {
        return p.fail();
    }
    let code = op_code(p, op).unwrap_or("");
    let (left, right) = (p.left(args), p.right(args));
    if matches!(code, "sc" | "dc" | "cc" | "rc") {
        expr_op(p, op);
        p.c(b'<');
        p.comp(left);
        p.s(">(");
        p.comp(right);
        p.c(b')');
        return;
    }
    if fold(p, code, op, left, right, None) {
        return;
    }
    if designated_init(p, code, left, right, None) {
        return;
    }
    let greater = operator_info(p.tree.node(op).num).1 == ">" && op_code(p, op).is_some();
    if greater {
        p.c(b'(');
    }
    if code == "cl" && left.is_some_and(|l| p.kind(l) == Kind::TypedName) {
        // A call prints its callee without parameter types.
        let func = left.expect("checked");
        if p.right(func).is_none_or(|r| p.kind(r) != Kind::FunctionType) {
            return p.fail();
        }
        subexpr(p, p.left(func));
    } else {
        subexpr(p, left);
    }
    if code == "ix" {
        p.c(b'[');
        p.comp(right);
        p.c(b']');
    } else {
        if code != "cl" {
            expr_op(p, op);
        }
        subexpr(p, right);
    }
    if greater {
        p.c(b')');
    }
}

fn trinary(p: &mut Printer<'_, '_>, id: Id) {
    let (Some(op), Some(arg1)) = (p.left(id), p.right(id)) else {
        return p.fail();
    };
    let Some(arg2) = p.right(arg1) else {
        return p.fail();
    };
    let (first, second, third) = (p.left(arg1), p.left(arg2), p.right(arg2));
    let code = op_code(p, op).unwrap_or("");
    if fold(p, code, op, first, second, Some(third)) {
        return;
    }
    if designated_init(p, code, first, second, Some(third)) {
        return;
    }
    if code == "qu" {
        subexpr(p, first);
        expr_op(p, op);
        subexpr(p, second);
        p.s(" : ");
        subexpr(p, third);
    } else {
        p.s("new ");
        if first.is_some_and(|f| p.left(f).is_some()) {
            subexpr(p, first);
            p.c(b' ');
        }
        p.comp(second);
        if third.is_some() {
            subexpr(p, third);
        }
    }
}

fn is_designated_init(p: &Printer<'_, '_>, id: Id) -> bool {
    matches!(p.kind(id), Kind::Binary | Kind::Trinary)
        && p.left(id).and_then(|op| op_code(p, op)).is_some_and(|code| matches!(code, "di" | "dx" | "dX"))
}

/// Designated initializers (`.x=(1)`, `[2]=(1)`, `[2 ... 3]=(1)`), as
/// libiberty prints them: chained designators go without the `=`.
fn designated_init(
    p: &mut Printer<'_, '_>,
    code: &str,
    first: Option<Id>,
    second: Option<Id>,
    third: Option<Option<Id>>,
) -> bool {
    if !matches!(code, "di" | "dx" | "dX") {
        return false;
    }
    p.c(if code == "di" { b'.' } else { b'[' });
    p.comp(first);
    let value = if code == "dX" {
        p.s(" ... ");
        p.comp(second);
        third.flatten()
    } else {
        second
    };
    if code != "di" {
        p.c(b']');
    }
    if value.is_some_and(|v| is_designated_init(p, v)) {
        p.comp(value);
    } else {
        p.c(b'=');
        subexpr(p, value);
    }
    true
}

/// Fold expressions (`fl`, `fr`, `fL`, `fR`), as libiberty prints them.
fn fold(
    p: &mut Printer<'_, '_>,
    code: &str,
    _op: Id,
    first: Option<Id>,
    second: Option<Id>,
    third: Option<Option<Id>>,
) -> bool {
    if !matches!(code, "fl" | "fr" | "fL" | "fR") {
        return false;
    }
    let Some(fold_op) = first else {
        p.fail();
        return true;
    };
    // A fold prints its packs whole.
    let hold = p.with_pack_index(-1);
    match code {
        "fl" => {
            p.s("(...");
            expr_op(p, fold_op);
            subexpr(p, second);
            p.c(b')');
        }
        "fr" => {
            p.c(b'(');
            subexpr(p, second);
            expr_op(p, fold_op);
            p.s("...)");
        }
        _ => {
            let third = third.flatten();
            p.c(b'(');
            subexpr(p, second);
            expr_op(p, fold_op);
            p.s("...");
            expr_op(p, fold_op);
            subexpr(p, third);
            p.c(b')');
        }
    }
    p.with_pack_index(hold);
    true
}

fn literal(p: &mut Printer<'_, '_>, id: Id) {
    let node = *p.tree.node(id);
    let (Some(ty), Some(value)) = (node.left, node.right) else {
        return p.fail();
    };
    let negative = node.kind == Kind::LiteralNeg;
    let style = p.literal_style(ty).unwrap_or(LiteralStyle::Default);
    let suffix = match style {
        LiteralStyle::Int => Some(""),
        LiteralStyle::Unsigned => Some("u"),
        LiteralStyle::Long => Some("l"),
        LiteralStyle::UnsignedLong => Some("ul"),
        LiteralStyle::LongLong => Some("ll"),
        LiteralStyle::UnsignedLongLong => Some("ull"),
        LiteralStyle::Default | LiteralStyle::Bool | LiteralStyle::Float | LiteralStyle::Void => None,
    };
    if let Some(suffix) = suffix
        && p.kind(value) == Kind::Name
    {
        if negative {
            p.c(b'-');
        }
        p.comp(Some(value));
        p.s(suffix);
        return;
    }
    if style == LiteralStyle::Bool && p.kind(value) == Kind::Name && !negative {
        match p.tree.text(value) {
            b"0" => return p.s("false"),
            b"1" => return p.s("true"),
            _ => {}
        }
    }
    p.c(b'(');
    p.comp(Some(ty));
    p.c(b')');
    if negative {
        p.c(b'-');
    }
    let float = style == LiteralStyle::Float;
    if float {
        p.c(b'[');
    }
    p.comp(Some(value));
    if float {
        p.c(b']');
    }
}

/// The argument pack a pack expansion's pattern names, if any.
#[expect(clippy::wildcard_enum_match_arm)]
pub(super) fn find_pack(p: &mut Printer<'_, '_>, id: Option<Id>) -> Option<Id> {
    let id = id?;
    match p.kind(id) {
        Kind::ParameterPack => p.left(id),
        Kind::TemplateParam => {
            let arg = p.lookup_raw(id)?;
            (p.kind(arg) == Kind::TemplateArgList).then_some(arg)
        }
        Kind::VendorType
        | Kind::PackExpansion
        | Kind::Lambda
        | Kind::Name
        | Kind::TaggedName
        | Kind::Operator
        | Kind::Builtin
        | Kind::ExtendedBuiltin
        | Kind::SubStd
        | Kind::FunctionParam
        | Kind::UnnamedType
        | Kind::DefaultArg
        | Kind::Number => None,
        Kind::ExtendedOperator | Kind::Ctor | Kind::Dtor => find_pack(p, p.left(id)),
        _ => {
            let left = p.left(id);
            find_pack(p, left).or_else(|| {
                let right = p.right(id);
                find_pack(p, right)
            })
        }
    }
}

pub(super) fn pack_length(p: &Printer<'_, '_>, mut pack: Id) -> i64 {
    let mut count = 0;
    loop {
        if p.kind(pack) != Kind::TemplateArgList || p.left(pack).is_none() {
            return count;
        }
        count += 1;
        match p.right(pack) {
            Some(next) => pack = next,
            None => return count,
        }
    }
}

/// `sizeof...` of an argument list: packs count their elements.
fn args_length(p: &mut Printer<'_, '_>, list: Id) -> i64 {
    let mut count = 0;
    let mut item = Some(list);
    while let Some(entry) = item {
        if p.kind(entry) != Kind::TemplateArgList {
            break;
        }
        let Some(arg) = p.left(entry) else { break };
        if p.kind(arg) == Kind::PackExpansion {
            let pattern = p.left(arg);
            count += find_pack(p, pattern).map_or(0, |pack| pack_length(p, pack));
        } else {
            count += 1;
        }
        item = p.right(entry);
    }
    count
}

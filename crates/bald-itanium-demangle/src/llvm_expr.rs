//! LLVM expression precedence and printing, separate from GNU's expression grammar.
use crate::expr::{find_pack, pack_length};
use bald_itanium_demangle_ast::{Id, Kind, NULLPTR, operator_info};
use bald_itanium_demangle_print::Printer;

fn code(p: &Printer<'_, '_>, id: Id) -> &'static str {
    let n = p.tree.node(id);
    if n.kind == Kind::Operator { operator_info(n.num).0 } else { "" }
}
fn op(p: &mut Printer<'_, '_>, id: Id) {
    if p.kind(id) == Kind::Operator {
        p.s(operator_info(p.tree.node(id).num).1.trim_end());
    } else {
        p.comp(Some(id));
    }
}
#[expect(clippy::wildcard_enum_match_arm)]
fn precedence(p: &Printer<'_, '_>, id: Option<Id>) -> u8 {
    let Some(id) = id else {
        return 0;
    };
    let node = p.tree.node(id);
    let op = node.left.map_or("", |op| code(p, op));
    match node.kind {
        Kind::Unary => {
            if matches!(op, "pp" | "mm") && node.right.is_some_and(|r| p.kind(r) == Kind::BinaryArgs) {
                1
            } else {
                2
            }
        }
        Kind::Binary | Kind::Trinary => match op {
            "cl" | "ix" | "dt" | "pt" | "sc" | "dc" | "cc" | "rc" => 1,
            "pm" | "ds" => 4,
            "ml" | "dv" | "rm" => 5,
            "pl" | "mi" => 6,
            "ls" | "rs" => 7,
            "ss" => 8,
            "lt" | "gt" | "le" | "ge" => 9,
            "eq" | "ne" => 10,
            "an" => 11,
            "eo" => 12,
            "or" => 13,
            "aa" => 14,
            "oo" => 15,
            "qu" => 16,
            "cm" => 18,
            "aS" | "pL" | "mI" | "mL" | "dV" | "rM" | "lS" | "rS" | "aN" | "oR" | "eO" => 17,
            _ => 0,
        },
        _ => 0,
    }
}
fn operand(p: &mut Printer<'_, '_>, id: Option<Id>, prec: u8, strictly: bool) {
    let paren = precedence(p, id) >= prec + u8::from(strictly);
    if paren {
        p.c(b'(');
        p.expression_context.parentheses += 1;
    }
    p.comp(id);
    if paren {
        p.expression_context.parentheses -= 1;
        p.c(b')');
    }
}
fn enclosed(p: &mut Printer<'_, '_>, id: Option<Id>) {
    p.c(b'(');
    p.expression_context.parentheses += 1;
    p.comp(id);
    p.expression_context.parentheses -= 1;
    p.c(b')');
}

#[expect(clippy::wildcard_enum_match_arm)]
pub(super) fn print(p: &mut Printer<'_, '_>, id: Id) -> bool {
    let n = *p.tree.node(id);
    match n.kind {
        Kind::Unary => unary(p, id),
        Kind::Binary => binary(p, id),
        Kind::Trinary => trinary(p, id),
        Kind::Literal | Kind::LiteralNeg => {
            let (Some(ty), Some(value)) = (n.left, n.right) else {
                p.fail();
                return true;
            };
            if p.tree.node(ty).kind == Kind::Builtin && p.tree.node(ty).num == NULLPTR {
                p.s("nullptr");
            } else if let Some(text) = crate::float::literal(p.tree, ty, value) {
                p.s(&text);
            } else {
                return false;
            }
        }
        _ => return false,
    }
    true
}
fn unary(p: &mut Printer<'_, '_>, id: Id) {
    let (Some(operator), Some(value)) = (p.left(id), p.right(id)) else {
        return p.fail();
    };
    let op_code = code(p, operator);
    if p.kind(value) == Kind::BinaryArgs {
        operand(p, p.left(value), 1, true);
        op(p, operator);
        return;
    }
    if matches!(op_code, "sZ" | "sP") {
        p.s(if op_code == "sP" { "sizeof... " } else { "sizeof..." });
        let hold = p.with_pack_index(-1);
        enclosed(p, Some(value));
        p.with_pack_index(hold);
        return;
    }
    if p.kind(operator) == Kind::Cast {
        enclosed(p, p.left(operator));
        enclosed(p, Some(value));
        return;
    }
    if op_code == "gs" {
        // LLVM keeps `::` only on new, delete and names.
        let expression = matches!(p.kind(value), Kind::Unary | Kind::Binary | Kind::Trinary);
        let inner = p.left(value).map_or("", |op| code(p, op));
        if !expression || matches!(inner, "nw" | "na" | "dl" | "da") {
            p.s("::");
        }
        p.comp(Some(value));
        return;
    }
    if matches!(op_code, "st" | "sz" | "at" | "az" | "nx" | "ti" | "te") {
        op(p, operator);
        if !matches!(op_code, "ti" | "te") {
            p.c(b' ');
        }
        enclosed(p, Some(value));
        return;
    }
    if op_code == "li" {
        // LLVM 23 separates a literal operator's suffix with a space.
        p.s("operator\"\" ");
        p.comp(Some(value));
        return;
    }
    op(p, operator);
    if matches!(op_code, "dl" | "da" | "tw") {
        p.c(b' ');
        p.comp(Some(value));
    } else {
        operand(p, Some(value), 2, false);
    }
}
fn binary(p: &mut Printer<'_, '_>, id: Id) {
    let (Some(operator), Some(args)) = (p.left(id), p.right(id)) else {
        return p.fail();
    };
    let op_code = code(p, operator);
    let (left, right) = (p.left(args), p.right(args));
    if special(p, op_code, left, right, None) {
        return;
    }
    if matches!(op_code, "sc" | "dc" | "cc" | "rc") {
        op(p, operator);
        p.c(b'<');
        p.comp(left);
        p.c(b'>');
        enclosed(p, right);
        return;
    }
    if op_code == "cl" {
        p.comp(left);
        enclosed(p, right);
        return;
    }
    let prec = precedence(p, Some(id));
    if matches!(op_code, "dt" | "pt" | "ds" | "pm") {
        operand(p, left, prec, true);
        op(p, operator);
        operand(p, right, prec, false);
        return;
    }
    if op_code == "ix" {
        operand(p, left, prec, false);
        p.c(b'[');
        p.comp(right);
        p.c(b']');
        return;
    }
    // LLVM only protects > and >> where they would close template arguments.
    let protect =
        matches!(op_code, "gt" | "rs") && p.expression_context.template && p.expression_context.parentheses == 0;
    if protect {
        p.c(b'(');
        p.expression_context.parentheses += 1;
    }
    let assign = prec == 17;
    operand(p, left, if assign { 15 } else { prec }, !assign);
    if op_code != "cm" {
        p.c(b' ');
    }
    op(p, operator);
    p.c(b' ');
    operand(p, right, prec, assign);
    if protect {
        p.expression_context.parentheses -= 1;
        p.c(b')');
    }
}
fn trinary(p: &mut Printer<'_, '_>, id: Id) {
    let (Some(operator), Some(a)) = (p.left(id), p.right(id)) else {
        return p.fail();
    };
    let Some(b) = p.right(a) else {
        return p.fail();
    };
    let (first, second, third) = (p.left(a), p.left(b), p.right(b));
    let op_code = code(p, operator);
    if special(p, op_code, first, second, third) {
        return;
    }
    if op_code == "qu" {
        operand(p, first, 16, false);
        p.s(" ? ");
        p.comp(second);
        p.s(" : ");
        operand(p, third, 17, true);
    } else {
        p.s(if op_code == "na" { "new[]" } else { "new" });
        if first.is_some_and(|f| p.left(f).is_some()) {
            enclosed(p, first);
        }
        p.c(b' ');
        p.comp(second);
        if let Some(init) = third.filter(|&t| p.left(t).is_some()) {
            if p.kind(init) == Kind::InitializerList {
                p.comp(Some(init));
            } else {
                enclosed(p, Some(init));
            }
        }
    }
}
fn special(p: &mut Printer<'_, '_>, code: &str, first: Option<Id>, second: Option<Id>, third: Option<Id>) -> bool {
    if matches!(code, "di" | "dx" | "dX") {
        p.c(if code == "di" { b'.' } else { b'[' });
        p.comp(first);
        let value = if code == "dX" {
            p.s(" ... ");
            p.comp(second);
            third
        } else {
            second
        };
        if code != "di" {
            p.c(b']');
        }
        let chained = value.and_then(|id| p.left(id)).is_some_and(|op| matches!(self::code(p, op), "di" | "dx" | "dX"));
        if !chained {
            p.s(" = ");
        }
        p.comp(value);
        return true;
    }
    if !matches!(code, "fl" | "fr" | "fL" | "fR") {
        return false;
    }
    let Some(operator) = first else {
        p.fail();
        return true;
    };
    let hold = p.with_pack_index(-1);
    let left = matches!(code, "fl" | "fL");
    let (pack, init) = if left && third.is_some() { (third, second) } else { (second, third) };
    p.c(b'(');
    p.expression_context.parentheses += 1;
    if left && let Some(init) = init {
        operand(p, Some(init), 3, true);
        p.c(b' ');
        op(p, operator);
        p.c(b' ');
    }
    if !left {
        expanded_pack(p, pack);
        p.c(b' ');
        op(p, operator);
        p.c(b' ');
    }
    p.s("...");
    if left {
        p.c(b' ');
        op(p, operator);
        p.c(b' ');
        expanded_pack(p, pack);
    }
    if !left && let Some(init) = init {
        p.c(b' ');
        op(p, operator);
        p.c(b' ');
        operand(p, Some(init), 3, true);
    }
    p.expression_context.parentheses -= 1;
    p.c(b')');
    p.with_pack_index(hold);
    true
}
fn expanded_pack(p: &mut Printer<'_, '_>, value: Option<Id>) {
    p.c(b'(');
    p.expression_context.parentheses += 1;
    if let Some(pack) = find_pack(p, value) {
        for i in 0..pack_length(p, pack) {
            if i != 0 {
                p.s(", ");
            }
            p.with_pack_index(i);
            p.comp(value);
        }
        p.with_pack_index(-1);
    } else {
        p.comp(value);
        p.s("...");
    }
    p.expression_context.parentheses -= 1;
    p.c(b')');
}

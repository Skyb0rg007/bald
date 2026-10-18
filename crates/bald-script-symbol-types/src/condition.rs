//! Resolve branch conditions whose values are known before layout. A layout
//! read invalidates the result, so provisional addresses never select a type.
use std::cell::Cell;

use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};
use bald_script_expr::{Env, Expr};

pub(super) fn value(
    expr: &Expr,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    defined: &dyn Fn(&str) -> bool,
) -> Option<u64> {
    let env = Condition {
        files,
        resolution,
        defined,
        known: Cell::new(true),
    };
    let value = bald_script_expr::eval(expr, &env).ok()?;
    env.known.get().then_some(value)
}

struct Condition<'a, 'link> {
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    defined: &'a dyn Fn(&str) -> bool,
    known: Cell<bool>,
}
impl Condition<'_, '_> {
    fn unknown(&self) -> u64 {
        self.known.set(false);
        0
    }
}
impl Env for Condition<'_, '_> {
    fn dot(&self) -> u64 {
        self.unknown()
    }
    fn symbol(&self, name: &str) -> Option<u64> {
        match self.resolution.lookup(name.as_bytes())?.def {
            Definition::Absolute(value) => Some(value),
            Definition::Section(r) => {
                let symbol = &self.files[r.file.index()].symbols[r.sym.index()];
                symbol.is_abs().then_some(symbol.st_value)
            }
            _ => None,
        }
    }
    fn defined(&self, name: &str) -> bool {
        (self.defined)(name)
    }
    fn section(&self, _: &str) -> Option<(u64, u64)> {
        self.unknown();
        None
    }
    fn headers_size(&self) -> u64 {
        self.unknown()
    }
    fn max_page_size(&self) -> u64 {
        self.unknown()
    }
    fn common_page_size(&self) -> u64 {
        self.unknown()
    }
}

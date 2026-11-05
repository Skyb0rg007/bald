use std::cell::Cell;

use bald_script_env::BaseEnv;
use bald_script_expr::{Expr, eval};

struct Context {
    dot: u64,
    common: u64,
    lld: bool,
    enabled: bool,
    note: Cell<Option<(u64, u64, u64)>>,
}

impl BaseEnv for Context {
    fn dot(&self) -> u64 {
        self.dot
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        None
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        None
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        0x10000
    }
    fn common_page_size(&self) -> u64 {
        self.common
    }
    fn lld(&self) -> bool {
        self.lld
    }
    fn relro_enabled(&self) -> bool {
        self.enabled
    }
    fn note_relro_end(&self, raw: u64, rounded: u64, prefix: u64) {
        self.note.set(Some((raw, rounded, prefix)));
    }
}

#[test]
fn lld_returns_max_page_but_records_common_page_padding() {
    for common in [0x1000, 0x10000] {
        for dot in [0, 0x10260, 0x11000, 0x20000] {
            for enabled in [false, true] {
                let env = Context { dot, common, lld: true, enabled, note: Cell::new(None) };
                let expr = Expr::DataSegmentRelroEnd(Box::new(Expr::Num(24)), Box::new(Expr::Num(7)));
                assert_eq!(eval(&expr, &env).unwrap(), (dot + 0xffff) & !0xffff);
                assert_eq!(env.note.get(), Some((dot, (dot + common - 1) & !(common - 1), dot)));
            }
        }
    }
}

#[test]
fn gnu_keeps_max_page_rounding_and_its_operands() {
    for enabled in [false, true] {
        let env = Context { dot: 0x10260, common: 0x1000, lld: false, enabled, note: Cell::new(None) };
        let expr = Expr::DataSegmentRelroEnd(Box::new(Expr::Num(24)), Box::new(Expr::Dot));
        assert_eq!(eval(&expr, &env).unwrap(), if enabled { 0x20000 - 24 } else { env.dot });
        assert_eq!(env.note.get(), enabled.then_some((env.dot + 24, 0x20000, env.dot)));
    }
}

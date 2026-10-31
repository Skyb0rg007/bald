use bald_script_env::{BaseEnv, SectionRef, SymbolOrigin};
use bald_script_expr::Expr;
use bald_script_expr::eval::eval_in_section;
use bald_script_operators::BinOp;

/// One output section `.text` at `address` holding `size` bytes.
struct Text {
    address: u64,
    size: u64,
}
impl BaseEnv for Text {
    fn lld(&self) -> bool {
        true
    }
    fn dot(&self) -> u64 {
        self.address
    }
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        (None, false)
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        None
    }
    fn symbol_provenance(&self, _: &[u8]) -> (Option<SectionRef>, SymbolOrigin) {
        (None, SymbolOrigin::Offset)
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((self.address, self.size))
    }
    fn section_ref(&self, _: &SectionRef) -> Option<(u64, u64)> {
        Some((self.address, self.size))
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        4096
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
}

fn below(delta: u64) -> Expr {
    Expr::Bin(
        BinOp::Sub,
        Box::new(Expr::Addr(".text".into())),
        Box::new(Expr::Num(delta)),
    )
}

/// LLD resolves a section-relative offset of -1 to the section's end
/// (`SectionBase::getOffset`): `ADDR(.text) - 1` is `ADDR(.text) +
/// SIZEOF(.text)` wherever the section is, not only at address zero.
#[test]
fn lld_section_end_sentinel_is_an_offset_not_an_address() {
    for address in [0, 0x10000, u64::MAX - 0xff] {
        let env = Text {
            address,
            size: 0x20,
        };
        let (value, _) = eval_in_section(&below(1), &env, None).unwrap();
        assert_eq!(value, address.wrapping_add(0x20), "{address:#x}");
        let (value, _) = eval_in_section(&below(2), &env, None).unwrap();
        assert_eq!(value, address.wrapping_sub(2), "{address:#x}");
    }
}

#[test]
fn lld_aligned_section_end_sentinel() {
    let env = Text {
        address: 0x401009,
        size: 0x28,
    };
    for (delta, expected) in [(2, 0x401031), (10, 0x401000)] {
        let expr = Expr::Align(Some(Box::new(below(delta))), Box::new(Expr::Num(8)));
        assert_eq!(eval_in_section(&expr, &env, None).unwrap().0, expected);
    }
}

use bald_script_env::{BaseEnv, SectionRef, SymbolOrigin};
use bald_script_expr::Expr;
use bald_script_expr::eval::{SymbolSection, eval_in_section};
use std::cell::Cell;

struct Legacy {
    relative: bool,
    sections: Cell<usize>,
    origins: Cell<usize>,
}
impl BaseEnv for Legacy {
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        Some(7)
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((0, 16))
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
    fn symbol_section(&self, _: &[u8]) -> Option<SectionRef> {
        self.sections.set(self.sections.get() + 1);
        self.relative.then_some(SectionRef::Output(0))
    }
    fn symbol_from_dot(&self, _: &[u8]) -> bool {
        self.origins.set(self.origins.get() + 1);
        true
    }
}
struct Combined {
    legacy: Legacy,
    lld: bool,
    reads: Cell<usize>,
}
impl BaseEnv for Combined {
    fn lld(&self) -> bool {
        self.lld
    }
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        Some(7)
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((0, 16))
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
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        self.legacy.symbol_section(name)
    }
    fn symbol_from_dot(&self, name: &[u8]) -> bool {
        self.legacy.symbol_from_dot(name)
    }
    fn symbol_provenance(&self, _: &[u8]) -> (Option<SectionRef>, SymbolOrigin) {
        self.reads.set(self.reads.get() + 1);
        (Some(SectionRef::Output(0)), SymbolOrigin::Dot)
    }
}
#[test]
fn default_adapter_preserves_legacy_answers_and_skips_origin_for_absolute_values() {
    for relative in [false, true] {
        let env = Legacy {
            relative,
            sections: Cell::new(0),
            origins: Cell::new(0),
        };
        assert_eq!(
            env.symbol_provenance(b"alias"),
            (
                relative.then_some(SectionRef::Output(0)),
                if relative {
                    SymbolOrigin::Dot
                } else {
                    SymbolOrigin::Ordinary
                }
            )
        );
        assert_eq!(env.sections.get(), 1);
        assert_eq!(env.origins.get(), usize::from(relative));
    }
}
#[test]
fn lld_reads_combined_provenance_once_while_gnu_keeps_its_legacy_query() {
    for lld in [false, true] {
        let env = Combined {
            legacy: Legacy {
                relative: true,
                sections: Cell::new(0),
                origins: Cell::new(0),
            },
            lld,
            reads: Cell::new(0),
        };
        let answer = eval_in_section(&Expr::Sym("alias".into()), &env, None).unwrap();
        assert_eq!(
            answer,
            (
                7,
                if lld {
                    SymbolSection::BodyDot(SectionRef::Output(0))
                } else {
                    SymbolSection::Section(SectionRef::Output(0))
                }
            )
        );
        assert_eq!(env.reads.get(), usize::from(lld));
        assert_eq!(env.legacy.sections.get(), usize::from(!lld));
        assert_eq!(env.legacy.origins.get(), 0);
    }
}

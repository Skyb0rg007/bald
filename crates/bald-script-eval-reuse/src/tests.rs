use super::*;
struct Environment {
    page: Cell<u64>,
    lld: Cell<bool>,
    relro: Cell<Option<(u64, u64, u64)>>,
    version: Cell<u64>,
}
impl Env for Environment {
    fn lld(&self) -> bool {
        self.lld.get()
    }
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
        let (page, relro) = (self.page.get(), self.relro.get());
        Some(Box::new(move || {
            self.page.set(page);
            self.relro.set(relro);
        }))
    }
    fn dot(&self) -> u64 {
        0
    }
    fn symbol(&self, _: &str) -> Option<u64> {
        Some(self.version.get())
    }
    fn section(&self, _: &str) -> Option<(u64, u64)> {
        None
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        8192
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
    fn note_data_segment(&self, _: u64, page: u64) {
        self.page.set(page);
    }
    fn note_relro_end(&self, raw: u64, rounded: u64, prefix_end: u64) {
        self.relro.set(Some((raw, rounded, prefix_end)));
    }
    fn data_segment_page_size(&self) -> u64 {
        self.page.get()
    }
}
#[test]
fn reads_after_effects_validate_against_speculative_state_and_roll_back() {
    let env = Environment {
        lld: Cell::new(false),
        page: Cell::new(8192),
        relro: Cell::new(None),
        version: Cell::new(3),
    };
    let trace = Trace {
        env: &env,
        reads: RefCell::default(),
        effects: RefCell::default(),
        reusable: Cell::new(true),
    };
    trace.note_data_segment(64, 4096);
    assert_eq!(trace.data_segment_page_size(), 4096);
    trace.note_relro_end(63, 64, 47);
    assert_eq!(trace.symbol("version"), Some(3));
    let record = Record {
        reads: trace.reads.into_inner(),
        effects: trace.effects.into_inner(),
        result: (64, SymbolSection::Absolute),
    };
    env.page.set(16384);
    env.relro.set(Some((1, 2, 0)));
    assert!(validate(&record, &env));
    assert_eq!(env.page.get(), 16384);
    assert_eq!(env.relro.get(), Some((1, 2, 0)));
    env.version.set(4);
    assert!(!validate(&record, &env));
    assert_eq!(env.page.get(), 16384);
    assert_eq!(env.relro.get(), Some((1, 2, 0)));
    for effect in &record.effects {
        apply(effect, &env);
    }
    assert_eq!(env.page.get(), 4096);
    assert_eq!(env.relro.get(), Some((63, 64, 47)));
}

#[test]
fn changing_dialect_invalidates_retained_arithmetic() {
    let env = Environment {
        page: Cell::new(8192),
        relro: Cell::new(None),
        version: Cell::new(u64::MAX),
        lld: Cell::new(false),
    };
    let expr = Expr::Bin(
        bald_script_operators::BinOp::Div,
        Box::new(Expr::Sym("version".into())),
        Box::new(Expr::Num(2)),
    );
    let trace = Trace {
        env: &env,
        reads: RefCell::default(),
        effects: RefCell::default(),
        reusable: Cell::new(true),
    };
    let result = bald_script_expr::eval::eval_in_section(&expr, &trace, None).unwrap();
    assert_eq!(result.0, 0);
    let record = Record {
        reads: trace.reads.into_inner(),
        effects: trace.effects.into_inner(),
        result,
    };
    assert!(validate(&record, &env));
    env.lld.set(true);
    assert!(!validate(&record, &env));
    assert_eq!(
        bald_script_expr::eval(&expr, &env).unwrap(),
        i64::MAX as u64
    );
}

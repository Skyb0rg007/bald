use super::*;
use bald_script_env::BaseEnv;
struct Environment {
    page: Cell<u64>,
    lld: Cell<bool>,
    relro: Cell<Option<(u64, u64, u64)>>,
    version: Cell<u64>,
}

#[test]
fn an_at_that_becomes_effectful_invalidates_before_running_any_hidden_effect() {
    struct At {
        page: Cell<u64>,
        effectful: Cell<bool>,
        version: Cell<u64>,
        assertions: RefCell<Vec<Vec<u8>>>,
    }
    impl BaseEnv for At {
        fn dot(&self) -> u64 {
            0
        }
        fn symbol(&self, _: &[u8]) -> Option<u64> {
            Some(self.version.get())
        }
        fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
            Some((0, 1))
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
        fn section_lma_effectful(&self, _: &[u8]) -> bool {
            self.effectful.get()
        }
        fn section_lma(&self, _: &[u8], _: Option<&SectionRef>) -> Option<u64> {
            let value = self.page.get();
            if self.effectful.get() {
                self.page.set(8192);
                self.assertions.borrow_mut().push(b"AT assertion".to_vec());
            }
            Some(value)
        }
    }
    let env = At {
        page: Cell::new(4096),
        effectful: Cell::new(false),
        version: Cell::new(1),
        assertions: RefCell::default(),
    };
    let expression = Expr::Bin(
        bald_script_operators::BinOp::Add,
        Box::new(Expr::LoadAddr("dep".into())),
        Box::new(Expr::Sym("version".into())),
    );
    let trace = Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
    let result = bald_script_expr::eval::eval_in_section(&expression, &trace, None).unwrap();
    assert_eq!(result.0, 4097);
    assert!(trace.reusable.get());
    let record = Record { reads: trace.reads.into_inner(), effects: trace.effects.into_inner(), result };
    env.effectful.set(true);
    env.version.set(2);
    assert!(!validate(&record, &env));
    assert_eq!(env.page.get(), 4096);
    assert!(env.assertions.borrow().is_empty());
    let trace = Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
    assert_eq!(bald_script_expr::eval::eval_in_section(&expression, &trace, None).unwrap().0, 4098);
    assert!(!trace.reusable.get());
    assert_eq!(*env.assertions.borrow(), [b"AT assertion".to_vec()]);
}
impl BaseEnv for Environment {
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
    fn symbol_from_dot(&self, _: &[u8]) -> bool {
        self.version.get() & 1 != 0
    }
    fn dot_section(&self) -> Option<SectionRef> {
        Some(SectionRef::Output(self.version.get() as u32))
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        Some(self.version.get())
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        None
    }
    fn section_lma(&self, _: &[u8], scope: Option<&SectionRef>) -> Option<u64> {
        Some(self.version.get() + if scope == Some(&SectionRef::Output(1)) { 100 } else { 200 })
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
fn serialized_loadaddr_queries_preserve_scope_and_reject_changed_context_values() {
    let env =
        Environment { lld: Cell::new(false), page: Cell::new(4096), relro: Cell::new(None), version: Cell::new(3) };
    let expression = Expr::LoadAddr(".text".into());
    for scope in [None, Some(SectionRef::Output(1)), Some(SectionRef::Output(2))] {
        let trace =
            Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
        let result = bald_script_expr::eval::eval_in_section(&expression, &trace, scope.as_ref()).unwrap();
        let record = Record { reads: trace.reads.into_inner(), effects: trace.effects.into_inner(), result };
        let bytes = serde_json::to_vec(&record).unwrap();
        let record: Record = serde_json::from_slice(&bytes).unwrap();
        let read = record.reads.iter().find(|read| read.method == Query::SectionLma.id()).unwrap();
        assert_eq!(read.name.as_deref(), Some(b".text".as_slice()));
        assert_eq!(read.section, scope);
        assert!(validate(&record, &env));
        assert_eq!(record.result, bald_script_expr::eval::eval_in_section(&expression, &env, scope.as_ref()).unwrap());
        env.version.set(4);
        assert!(!validate(&record, &env));
        env.version.set(3);
    }
}
#[test]
fn changing_dot_section_invalidates_retained_provenance_at_same_address() {
    let env =
        Environment { lld: Cell::new(true), page: Cell::new(4096), relro: Cell::new(None), version: Cell::new(0) };
    let trace = Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
    let expr = Expr::Bin(bald_script_operators::BinOp::Add, Box::new(Expr::Dot), Box::new(Expr::Num(3)));
    let result = bald_script_expr::eval::eval_in_section(&expr, &trace, None).unwrap();
    assert_eq!(result, (3, SymbolSection::BodyDot(SectionRef::Output(0))));
    let record = Record { reads: trace.reads.into_inner(), effects: trace.effects.into_inner(), result };
    assert!(validate(&record, &env));
    env.version.set(1);
    assert!(!validate(&record, &env));
}
#[test]
fn reads_after_effects_validate_against_speculative_state_and_roll_back() {
    let env =
        Environment { lld: Cell::new(false), page: Cell::new(8192), relro: Cell::new(None), version: Cell::new(3) };
    let trace = Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
    trace.note_data_segment(64, 4096);
    assert_eq!(trace.data_segment_page_size(), 4096);
    trace.note_relro_end(63, 64, 47);
    assert_eq!(trace.symbol(b"version"), Some(3));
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
    let expr =
        Expr::Bin(bald_script_operators::BinOp::Div, Box::new(Expr::Sym("version".into())), Box::new(Expr::Num(2)));
    let trace = Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
    let result = bald_script_expr::eval::eval_in_section(&expr, &trace, None).unwrap();
    assert_eq!(result.0, 0);
    let record = Record { reads: trace.reads.into_inner(), effects: trace.effects.into_inner(), result };
    assert!(validate(&record, &env));
    env.lld.set(true);
    assert!(!validate(&record, &env));
    assert_eq!(bald_script_expr::eval(&expr, &env).unwrap(), i64::MAX as u64);
}

/// Exercise every speculative prefix, including effects after the final read.
/// The event log is part of the checkpoint, so duplicated commits are visible.
#[test]
fn serialized_effect_transactions_restore_every_rejected_prefix() {
    struct Oracle {
        events: RefCell<Vec<(u64, u64, u64)>>,
        checkpoint: bool,
    }
    impl BaseEnv for Oracle {
        fn dot(&self) -> u64 {
            0
        }
        fn symbol(&self, _: &[u8]) -> Option<u64> {
            Some(self.events.borrow().len() as u64)
        }
        fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
            None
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
        fn note_data_segment(&self, a: u64, b: u64) {
            self.events.borrow_mut().push((a, b, 0));
        }
        fn note_relro_end(&self, a: u64, b: u64, c: u64) {
            self.events.borrow_mut().push((a, b, c));
        }
        fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
            self.checkpoint.then(|| {
                let saved = self.events.borrow().clone();
                Box::new(move || *self.events.borrow_mut() = saved) as Box<dyn FnOnce()>
            })
        }
    }
    let env = Oracle { events: RefCell::default(), checkpoint: true };
    let record = Record {
        effects: vec![Effect::Data(1, 2), Effect::Relro(3, 4, 5), Effect::Data(6, 7), Effect::Relro(8, 9, 10)],
        reads: (0..4)
            .map(|i| Read {
                effects: i,
                method: 1,
                name: Some("state".into()),
                section: None,
                value: serde_json::json!(i),
            })
            .collect(),
        result: (42, SymbolSection::Absolute),
    };
    let bytes = serde_json::to_vec(&record).unwrap();
    for fail in 0..4 {
        let mut candidate: Record = serde_json::from_slice(&bytes).unwrap();
        candidate.reads[fail].value = serde_json::json!(99);
        assert!(!validate(&candidate, &env));
        assert!(env.events.borrow().is_empty(), "read {fail} leaked effects");
    }
    for invalid in [usize::MAX, 5] {
        let mut candidate: Record = serde_json::from_slice(&bytes).unwrap();
        candidate.reads[2].effects = invalid;
        assert!(!validate(&candidate, &env));
        assert!(env.events.borrow().is_empty());
    }
    let mut reversed: Record = serde_json::from_slice(&bytes).unwrap();
    reversed.reads[3].effects = 0;
    assert!(!validate(&reversed, &env));
    assert!(env.events.borrow().is_empty());
    assert!(validate(&record, &env));
    assert!(env.events.borrow().is_empty());
    for effect in &record.effects {
        apply(effect, &env);
    }
    assert_eq!(*env.events.borrow(), [(1, 2, 0), (3, 4, 5), (6, 7, 0), (8, 9, 10)]);
    let unsupported = Oracle { events: RefCell::default(), checkpoint: false };
    assert!(!validate(&record, &unsupported));
    assert!(unsupported.events.borrow().is_empty());
    // With no reads after an effect, validation needs no checkpoint and
    // must leave terminal effects for the single commit phase.
    let terminal = Record {
        reads: vec![Read { effects: 0, method: 0, name: None, section: None, value: serde_json::json!(0) }],
        effects: vec![Effect::Data(11, 12), Effect::Relro(13, 14, 15)],
        result: (1, SymbolSection::Absolute),
    };
    assert!(validate(&terminal, &unsupported));
    assert!(unsupported.events.borrow().is_empty());
    for effect in &terminal.effects {
        apply(effect, &unsupported);
    }
    assert_eq!(*unsupported.events.borrow(), [(11, 12, 0), (13, 14, 15)]);
    // Derive a record from the real evaluator, then compare successful reuse
    // and every rejected-prefix fallback with independent uncached evaluation.
    // Reading state between the effect kinds makes wrong order observable;
    // the last DATA effect must still commit although no read follows it.
    let expression = Expr::Chain(
        Box::new(Expr::Sym("state".into())),
        vec![
            (
                bald_script_operators::BinOp::Add,
                Expr::DataSegmentAlign(Box::new(Expr::Num(4096)), Box::new(Expr::Num(4096))),
            ),
            (bald_script_operators::BinOp::Add, Expr::Sym("state".into())),
            (
                bald_script_operators::BinOp::Add,
                Expr::DataSegmentRelroEnd(Box::new(Expr::Num(0)), Box::new(Expr::Sym("state".into()))),
            ),
            (bald_script_operators::BinOp::Add, Expr::Sym("state".into())),
            (
                bald_script_operators::BinOp::Add,
                Expr::DataSegmentAlign(Box::new(Expr::Num(8192)), Box::new(Expr::Num(4096))),
            ),
        ],
    );
    let initial = vec![(91, 92, 93)];
    let fresh = Oracle { events: RefCell::new(initial.clone()), checkpoint: true };
    let expected = bald_script_expr::eval::eval_in_section(&expression, &fresh, None).unwrap();
    let traced = Oracle { events: RefCell::new(initial.clone()), checkpoint: true };
    let trace =
        Trace { env: &traced, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
    let recorded_result = bald_script_expr::eval::eval_in_section(&expression, &trace, None).unwrap();
    assert_eq!(recorded_result, expected);
    let actual =
        Record { reads: trace.reads.into_inner(), effects: trace.effects.into_inner(), result: recorded_result };
    let encoded = serde_json::to_vec(&actual).unwrap();
    for rejected in 0..=actual.reads.len() {
        let replay = Oracle { events: RefCell::new(initial.clone()), checkpoint: true };
        let mut candidate: Record = serde_json::from_slice(&encoded).unwrap();
        if rejected < candidate.reads.len() {
            candidate.reads[rejected].value = serde_json::json!({"invalid": true});
        }
        let accepted = validate(&candidate, &replay);
        assert_eq!(*replay.events.borrow(), initial);
        let result = if accepted {
            assert_eq!(rejected, actual.reads.len());
            for effect in &candidate.effects {
                apply(effect, &replay);
            }
            candidate.result
        } else {
            assert!(rejected < actual.reads.len());
            bald_script_expr::eval::eval_in_section(&expression, &replay, None).unwrap()
        };
        assert_eq!(result, expected, "read prefix {rejected}");
        assert_eq!(*replay.events.borrow(), *fresh.events.borrow());
    }
    for obsolete in [b"{}".as_slice(), b"{\"effects\":[{\"Relro\":[1,2]}]}".as_slice()] {
        assert!(serde_json::from_slice::<Record>(obsolete).is_err());
    }
}

#[test]
fn independent_region_fields_are_forwarded_and_validated_separately() {
    struct Regions {
        origin: Cell<Option<u64>>,
        length: Cell<Option<u64>>,
    }
    impl BaseEnv for Regions {
        fn dot(&self) -> u64 {
            0
        }
        fn symbol(&self, _: &[u8]) -> Option<u64> {
            None
        }
        fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
            None
        }
        fn region_origin(&self, name: &[u8]) -> Option<u64> {
            (name == b"FLASH").then(|| self.origin.get()).flatten()
        }
        fn region_length(&self, name: &[u8]) -> Option<u64> {
            (name == b"FLASH").then(|| self.length.get()).flatten()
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
    let env = Regions { origin: Cell::new(Some(4660)), length: Cell::new(Some(22136)) };
    // The combined accessor deliberately remains absent. A transparent Env
    // adapter must preserve independently implemented accessors as well.
    for expression in [Expr::Origin("FLASH".into()), Expr::Length("FLASH".into())] {
        for (origin, length) in [(Some(4660), Some(22136)), (Some(0), None), (None, Some(u64::MAX))] {
            env.origin.set(origin);
            env.length.set(length);
            let trace =
                Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
            let direct = bald_script_expr::eval(&expression, &env);
            let traced = bald_script_expr::eval(&expression, &trace);
            match (direct, traced) {
                (Ok(value), Ok(traced)) => {
                    assert_eq!(value, traced);
                    let record = Record {
                        reads: trace.reads.into_inner(),
                        effects: vec![],
                        result: (value, SymbolSection::Absolute),
                    };
                    assert!(validate(&record, &env));
                    let origin_query = matches!(expression, Expr::Origin(_));
                    let unused = if origin_query { &env.length } else { &env.origin };
                    unused.set(Some(99));
                    assert!(validate(&record, &env), "unread region field is not a dependency");
                    let used = if origin_query { &env.origin } else { &env.length };
                    used.set(None);
                    assert!(!validate(&record, &env));
                    used.set(Some(42));
                    assert!(!validate(&record, &env));
                }
                (Err(_), Err(_)) => {}
                _ => panic!("trace must preserve direct evaluation"),
            }
        }
    }
}

#[test]
fn alias_origin_is_a_retained_dependency_even_at_the_same_address() {
    let env =
        Environment { lld: Cell::new(true), page: Cell::new(4096), relro: Cell::new(None), version: Cell::new(0) };
    let trace = Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
    assert!(!trace.symbol_from_dot(b"alias"));
    let record = Record {
        reads: trace.reads.into_inner(),
        effects: trace.effects.into_inner(),
        result: (0, SymbolSection::Absolute),
    };
    assert!(validate(&record, &env));
    env.version.set(1);
    assert!(!validate(&record, &env));
}

#[test]
fn combined_origin_change_invalidates_reuse_at_the_same_address_and_section() {
    struct Alias {
        origin: Cell<bool>,
    }
    impl BaseEnv for Alias {
        fn dot(&self) -> u64 {
            0
        }
        fn symbol(&self, _: &[u8]) -> Option<u64> {
            Some(7)
        }
        fn symbol_section(&self, _: &[u8]) -> Option<SectionRef> {
            Some(SectionRef::Output(0))
        }
        fn symbol_from_dot(&self, _: &[u8]) -> bool {
            self.origin.get()
        }
        fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
            None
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
    let env = Alias { origin: Cell::new(false) };
    let trace = Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
    assert_eq!(
        trace.symbol_provenance(b"alias"),
        (Some(SectionRef::Output(0)), bald_script_env::SymbolOrigin::Ordinary)
    );
    let record = Record {
        reads: trace.reads.into_inner(),
        effects: trace.effects.into_inner(),
        result: (7, SymbolSection::Section(SectionRef::Output(0))),
    };
    assert!(validate(&record, &env));
    env.origin.set(true);
    assert!(!validate(&record, &env));
}

#[test]
fn dot_offset_phase_invalidates_reuse_at_the_same_value_and_owner() {
    struct Phase(Cell<bool>);
    impl BaseEnv for Phase {
        fn dot(&self) -> u64 {
            0
        }
        fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
            (Some(SectionRef::Output(0)), self.0.get())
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
            4096
        }
        fn common_page_size(&self) -> u64 {
            4096
        }
    }
    let env = Phase(Cell::new(true));
    let trace = Trace { env: &env, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) };
    assert_eq!(trace.dot_provenance(), (Some(SectionRef::Output(0)), true));
    let record = Record {
        reads: trace.reads.into_inner(),
        effects: Vec::new(),
        result: (0, SymbolSection::DotIn(SectionRef::Output(0))),
    };
    assert!(validate(&record, &env));
    env.0.set(false);
    assert!(!validate(&record, &env));
}

fn probe_trace(probe: &bald_script_env_methods::probe::Distinct) -> Trace<'_> {
    Trace { env: probe, reads: RefCell::default(), effects: RefCell::default(), reusable: Cell::new(true) }
}

#[test]
fn every_env_query_is_forwarded_recorded_once_and_replayed() {
    let probe = bald_script_env_methods::probe::Distinct::default();
    for query in Query::ALL {
        let trace = probe_trace(&probe);
        assert!(probe.forwards(&trace, query), "{query:?} is not forwarded");
        let reads = trace.reads.into_inner();
        assert_eq!(reads.len(), 1, "{query:?} must record exactly its own read");
        assert_eq!(reads[0].method, query.id(), "{query:?}");
        assert_eq!(matches(&reads[0], &probe), Some(true), "{query:?}");
    }
}

#[test]
fn every_env_hook_has_an_explicit_trace_decision() {
    use bald_script_env_methods::Hook;
    let probe = bald_script_env_methods::probe::Distinct::default();
    for hook in Hook::ALL {
        let trace = probe_trace(&probe);
        let forwarded = probe.forwards_hook(&trace, hook);
        match hook {
            // The trace's caller owns the transaction around recorded effects.
            Hook::EffectCheckpoint => assert!(!forwarded),
            Hook::NoteRelroEnd | Hook::NoteDataSegment | Hook::NoteHeadersRead => {
                assert!(forwarded, "{hook:?}");
                assert_eq!(trace.effects.borrow().len(), 1, "{hook:?} is recorded");
            }
            Hook::NoteAssert => {
                assert!(forwarded);
                assert!(!trace.reusable.get(), "assertions are not reusable");
            }
        }
    }
}

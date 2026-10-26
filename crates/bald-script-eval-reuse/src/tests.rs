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
    fn dot_section(&self) -> Option<SectionRef> {
        Some(SectionRef::Output(self.version.get() as u32))
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        Some(self.version.get())
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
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
fn changing_dot_section_invalidates_retained_provenance_at_same_address() {
    let env = Environment {
        lld: Cell::new(true),
        page: Cell::new(4096),
        relro: Cell::new(None),
        version: Cell::new(0),
    };
    let trace = Trace {
        env: &env,
        reads: RefCell::default(),
        effects: RefCell::default(),
        reusable: Cell::new(true),
    };
    let expr = Expr::Bin(
        bald_script_operators::BinOp::Add,
        Box::new(Expr::Dot),
        Box::new(Expr::Num(3)),
    );
    let result = bald_script_expr::eval::eval_in_section(&expr, &trace, None).unwrap();
    assert_eq!(result, (3, SymbolSection::Section(SectionRef::Output(0))));
    let record = Record {
        reads: trace.reads.into_inner(),
        effects: trace.effects.into_inner(),
        result,
    };
    assert!(validate(&record, &env));
    env.version.set(1);
    assert!(!validate(&record, &env));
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

/// Exercise every speculative prefix, including effects after the final read.
/// The event log is part of the checkpoint, so duplicated commits are visible.
#[test]
fn serialized_effect_transactions_restore_every_rejected_prefix() {
    struct Oracle {
        events: RefCell<Vec<(u64, u64, u64)>>,
        checkpoint: bool,
    }
    impl Env for Oracle {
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
    let env = Oracle {
        events: RefCell::default(),
        checkpoint: true,
    };
    let record = Record {
        effects: vec![
            Effect::Data(1, 2),
            Effect::Relro(3, 4, 5),
            Effect::Data(6, 7),
            Effect::Relro(8, 9, 10),
        ],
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
    assert_eq!(
        *env.events.borrow(),
        [(1, 2, 0), (3, 4, 5), (6, 7, 0), (8, 9, 10)]
    );
    let unsupported = Oracle {
        events: RefCell::default(),
        checkpoint: false,
    };
    assert!(!validate(&record, &unsupported));
    assert!(unsupported.events.borrow().is_empty());
    // With no reads after an effect, validation needs no checkpoint and
    // must leave terminal effects for the single commit phase.
    let terminal = Record {
        reads: vec![Read {
            effects: 0,
            method: 0,
            name: None,
            section: None,
            value: serde_json::json!(0),
        }],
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
                Expr::DataSegmentRelroEnd(
                    Box::new(Expr::Num(0)),
                    Box::new(Expr::Sym("state".into())),
                ),
            ),
            (bald_script_operators::BinOp::Add, Expr::Sym("state".into())),
            (
                bald_script_operators::BinOp::Add,
                Expr::DataSegmentAlign(Box::new(Expr::Num(8192)), Box::new(Expr::Num(4096))),
            ),
        ],
    );
    let initial = vec![(91, 92, 93)];
    let fresh = Oracle {
        events: RefCell::new(initial.clone()),
        checkpoint: true,
    };
    let expected = bald_script_expr::eval::eval_in_section(&expression, &fresh, None).unwrap();
    let traced = Oracle {
        events: RefCell::new(initial.clone()),
        checkpoint: true,
    };
    let trace = Trace {
        env: &traced,
        reads: RefCell::default(),
        effects: RefCell::default(),
        reusable: Cell::new(true),
    };
    let recorded_result =
        bald_script_expr::eval::eval_in_section(&expression, &trace, None).unwrap();
    assert_eq!(recorded_result, expected);
    let actual = Record {
        reads: trace.reads.into_inner(),
        effects: trace.effects.into_inner(),
        result: recorded_result,
    };
    let encoded = serde_json::to_vec(&actual).unwrap();
    for rejected in 0..=actual.reads.len() {
        let replay = Oracle {
            events: RefCell::new(initial.clone()),
            checkpoint: true,
        };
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
    for obsolete in [
        b"{}".as_slice(),
        b"{\"effects\":[{\"Relro\":[1,2]}]}".as_slice(),
    ] {
        assert!(serde_json::from_slice::<Record>(obsolete).is_err());
    }
}

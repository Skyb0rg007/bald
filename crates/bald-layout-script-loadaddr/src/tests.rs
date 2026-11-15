use super::{Context, commit, evaluate};
use bald_script_env::{BaseEnv, Env};
use bald_script_env_methods::probe::Distinct;
use bald_script_env_methods::{Hook, Query};
use bald_script_expr::Expr;
use bald_script_operators::BinOp;
use rustc_hash::FxHashMap;
use std::cell::{Cell, RefCell};

struct Environment {
    page: Cell<u64>,
    effects: RefCell<Vec<String>>,
    hooks: Cell<u64>,
}
impl Environment {
    fn new() -> Self {
        Self { page: Cell::new(4096), effects: RefCell::default(), hooks: Cell::new(0) }
    }
}
impl BaseEnv for Environment {
    fn dot(&self) -> u64 {
        0x1800
    }
    fn symbol(&self, _: &[u8]) -> Option<u64> {
        None
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        Some((0, 1))
    }
    fn headers_size(&self) -> u64 {
        64
    }
    fn max_page_size(&self) -> u64 {
        4096
    }
    fn common_page_size(&self) -> u64 {
        4096
    }
    fn data_segment_page_size(&self) -> u64 {
        self.page.get()
    }
    fn note_data_segment(&self, start: u64, page: u64) {
        self.hooks.set(self.hooks.get() + 1);
        self.page.set(page);
        self.effects.borrow_mut().push(format!("data {start} {page}"));
    }
    fn note_relro_end(&self, end: u64, rounded: u64, prefix: u64) {
        self.hooks.set(self.hooks.get() + 1);
        self.effects.borrow_mut().push(format!("relro {end} {rounded} {prefix}"));
    }
    fn note_assert(&self, message: &[u8]) -> bool {
        self.hooks.set(self.hooks.get() + 1);
        self.effects.borrow_mut().push(format!("assert {message:?}"));
        false
    }
    fn note_headers_read(&self) {
        self.hooks.set(self.hooks.get() + 1);
        self.effects.borrow_mut().push("headers".into());
    }
    fn effect_checkpoint(&self) -> Option<Box<dyn FnOnce() + '_>> {
        let (page, length) = (self.page.get(), self.effects.borrow().len());
        Some(Box::new(move || {
            self.page.set(page);
            self.effects.borrow_mut().truncate(length);
        }))
    }
}

#[test]
fn valid_at_chains_have_no_recursive_call_stack_or_arbitrary_depth_limit() {
    for length in [80, 4096] {
        let mut bases = FxHashMap::from_iter([(b"s0".to_vec(), Expr::Num(0x80000))]);
        for index in 1..length {
            bases.insert(
                format!("s{index}").into_bytes(),
                Expr::Bin(
                    BinOp::Add,
                    Box::new(Expr::LoadAddr(format!("s{}", index - 1).into())),
                    Box::new(Expr::Num(1)),
                ),
            );
        }
        let reads = Cell::new(0);
        let root = &bases[format!("s{}", length - 1).as_bytes()];
        let result = evaluate(
            root,
            &Environment::new(),
            None,
            &|name| {
                reads.set(reads.get() + 1);
                bases.get(name)
            },
            &|| true,
        );
        assert_eq!(result, Some(0x80000 + length - 1));
        assert!(reads.get() < length * 4, "a chain requires linear dependency work");
    }
}

#[test]
fn wide_pure_conditional_and_diamond_graphs_prepare_dependencies_in_linear_work() {
    for width in [64, 1024, 4096] {
        let mut bases = FxHashMap::from_iter([(
            b"common".to_vec(),
            Expr::Bin(BinOp::Add, Box::new(Expr::Num(1)), Box::new(Expr::Num(1))),
        )]);
        let mut operands = Vec::new();
        for index in 0..width {
            let name = format!("d{index}");
            bases.insert(
                name.as_bytes().to_vec(),
                Expr::Bin(BinOp::Add, Box::new(Expr::LoadAddr("common".into())), Box::new(Expr::Num(index))),
            );
            operands.push((
                BinOp::Add,
                Expr::Cond(
                    Box::new(Expr::Num(1)),
                    Box::new(Expr::LoadAddr(name.into())),
                    Box::new(Expr::LoadAddr("untaken_cycle".into())),
                ),
            ));
        }
        let expression = Expr::Chain(Box::new(Expr::Num(0)), operands);
        let reads = Cell::new(0);
        let result = evaluate(
            &expression,
            &Environment::new(),
            None,
            &|name| {
                reads.set(reads.get() + 1);
                bases.get(name)
            },
            &|| true,
        );
        assert_eq!(result, Some(width * 2 + width * (width - 1) / 2));
        assert!(reads.get() < width * 8, "wide/diamond graphs must not retry a growing prefix");
    }
}

#[test]
fn effectful_header_chains_compose_logs_and_commit_each_hook_once() {
    for length in [80, 1024, 4096] {
        let mut bases = FxHashMap::from_iter([(b"s0".to_vec(), Expr::Num(0x80000))]);
        for index in 1..length {
            bases.insert(
                format!("s{index}").into_bytes(),
                Expr::Bin(
                    BinOp::Add,
                    Box::new(Expr::SizeOfHeaders),
                    Box::new(Expr::LoadAddr(format!("s{}", index - 1).into())),
                ),
            );
        }
        let env = Environment::new();
        let root = &bases[format!("s{}", length - 1).as_bytes()];
        let reads = Cell::new(0);
        assert_eq!(
            evaluate(
                root,
                &env,
                None,
                &|name| {
                    reads.set(reads.get() + 1);
                    bases.get(name)
                },
                &|| true
            ),
            Some(0x80000 + (length - 1) * 64)
        );
        assert_eq!(env.hooks.get(), length - 1, "memo application must not replay transitive hooks per frame");
        assert!(reads.get() < length * 4);
        assert_eq!(env.effects.borrow().len() as u64, length - 1);
    }
}

#[test]
fn effectful_stable_wide_graphs_keep_linear_query_and_hook_work() {
    for width in [64, 1024, 4096] {
        let mut bases = FxHashMap::default();
        let mut operands = Vec::new();
        for index in 0..width {
            let name = format!("d{index}");
            bases.insert(
                name.as_bytes().to_vec(),
                Expr::Bin(BinOp::Add, Box::new(Expr::SizeOfHeaders), Box::new(Expr::Num(index))),
            );
            operands.push((BinOp::Add, Expr::LoadAddr(name.into())));
        }
        let expression = Expr::Chain(Box::new(Expr::SizeOfHeaders), operands);
        let env = Environment::new();
        let reads = Cell::new(0);
        assert_eq!(
            evaluate(
                &expression,
                &env,
                None,
                &|name| {
                    reads.set(reads.get() + 1);
                    bases.get(name)
                },
                &|| true
            ),
            Some(64 * (width + 1) + width * (width - 1) / 2)
        );
        assert_eq!(env.hooks.get(), width + 1);
        assert!(reads.get() < width * 4);
    }
}

#[test]
fn cached_conditional_truth_replays_its_observable_effects_once() {
    let dependency = Expr::Bin(BinOp::Add, Box::new(Expr::SizeOfHeaders), Box::new(Expr::Num(1)));
    let root = Expr::Cond(
        Box::new(Expr::Chain(Box::new(Expr::SizeOfHeaders), vec![(BinOp::Add, Expr::LoadAddr("dep".into()))])),
        Box::new(Expr::SizeOfHeaders),
        Box::new(Expr::Num(0)),
    );
    let expanded = Expr::Cond(
        Box::new(Expr::Chain(Box::new(Expr::SizeOfHeaders), vec![(BinOp::Add, dependency.clone())])),
        Box::new(Expr::SizeOfHeaders),
        Box::new(Expr::Num(0)),
    );
    let fresh = Environment::new();
    let expected = bald_script_expr::eval::eval_load_query(&expanded, &fresh, None, None, false).unwrap();
    let env = Environment::new();
    assert_eq!(evaluate(&root, &env, None, &|name| (name == b"dep").then_some(&dependency), &|| true), Some(expected));
    assert_eq!(*env.effects.borrow(), *fresh.effects.borrow());
    assert_eq!(env.hooks.get(), 3);
}

#[test]
fn literal_and_dependency_free_at_queries_do_not_request_a_graph_proof() {
    for expression in [Expr::Num(5), Expr::Align(None, Box::new(Expr::Num(256)))] {
        let expected =
            bald_script_expr::eval::eval_load_query(&expression, &Environment::new(), None, None, false).unwrap();
        assert_eq!(
            evaluate(&expression, &Environment::new(), None, &|_| panic!("no dependency lookup"), &|| panic!(
                "no graph proof"
            )),
            Some(expected)
        );
    }
}

#[test]
fn growing_conditional_conditions_do_not_revisit_their_prepared_ast_prefixes() {
    for depth in [64, 128, 256] {
        let dependency = Expr::Bin(BinOp::Add, Box::new(Expr::Num(1)), Box::new(Expr::Num(1)));
        let mut expression = Expr::LoadAddr("dep".into());
        for _ in 0..depth {
            expression = Expr::Cond(
                Box::new(Expr::Bin(BinOp::Add, Box::new(expression), Box::new(Expr::LoadAddr("dep".into())))),
                Box::new(Expr::Num(1)),
                Box::new(Expr::Num(0)),
            );
        }
        let reads = Cell::new(0);
        assert_eq!(
            evaluate(
                &expression,
                &Environment::new(),
                None,
                &|name| {
                    reads.set(reads.get() + 1);
                    (name == b"dep").then_some(&dependency)
                },
                &|| true
            ),
            Some(1)
        );
        assert!(reads.get() < depth * 16, "nested condition evaluation must consume prepared truth values");
    }
}

#[test]
fn cycles_fail_and_untaken_conditional_cycles_are_not_dependencies() {
    let env = Environment::new();
    for bases in [
        FxHashMap::from_iter([(b"a".to_vec(), Expr::LoadAddr("a".into()))]),
        FxHashMap::from_iter([
            (b"a".to_vec(), Expr::LoadAddr("b".into())),
            (b"b".to_vec(), Expr::LoadAddr("a".into())),
        ]),
    ] {
        assert_eq!(evaluate(&bases[b"a".as_slice()], &env, None, &|name| bases.get(name), &|| true), None);
        assert!(env.effects.borrow().is_empty());
    }
    let conditional =
        Expr::Cond(Box::new(Expr::Num(0)), Box::new(Expr::LoadAddr("self".into())), Box::new(Expr::Num(7)));
    assert_eq!(evaluate(&conditional, &env, None, &|_| Some(&conditional), &|| true), Some(7));
}

#[test]
fn dependency_effects_run_in_order_once_and_memo_values_follow_current_page_state() {
    let dependency = Expr::DataSegmentRelroEnd(Box::new(Expr::Num(0)), Box::new(Expr::Num(1)));
    let align = |page| Expr::DataSegmentAlign(Box::new(Expr::Num(page)), Box::new(Expr::Num(4096)));
    let root = Expr::Chain(
        Box::new(Expr::Assert(Box::new(Expr::Num(0)), "record once".into())),
        vec![
            (BinOp::Add, align(8192)),
            (BinOp::Add, Expr::LoadAddr("dep".into())),
            (BinOp::Add, align(16384)),
            (BinOp::Add, Expr::LoadAddr("dep".into())),
        ],
    );
    let inlined = Expr::Chain(
        Box::new(Expr::Assert(Box::new(Expr::Num(0)), "record once".into())),
        vec![
            (BinOp::Add, align(8192)),
            (BinOp::Add, dependency.clone()),
            (BinOp::Add, align(16384)),
            (BinOp::Add, dependency.clone()),
        ],
    );
    let fresh = Environment::new();
    let expected = bald_script_expr::eval::eval_load_query(&inlined, &fresh, None, None, false).unwrap();
    let env = Environment::new();
    assert_eq!(evaluate(&root, &env, None, &|name| (name == b"dep").then_some(&dependency), &|| false), Some(expected));
    assert_eq!(env.page.get(), fresh.page.get());
    assert_eq!(*env.effects.borrow(), *fresh.effects.borrow());
}

#[test]
fn a_dependency_free_adapter_forwards_queries_and_defers_effects_until_commit() {
    let probe = Distinct::default();
    let context = Context {
        env: &probe,
        bases: &|_| None,
        completed: &FxHashMap::default(),
        missing: Cell::new(None),
        effects: RefCell::default(),
        page: Cell::new(probe.data_segment_page_size()),
    };
    for query in Query::ALL {
        assert!(probe.forwards(&context, query), "{query:?}");
    }
    for hook in Hook::ALL {
        assert!(!probe.forwards_hook(&context, hook), "{hook:?}");
    }
    assert!(probe.log.borrow().is_empty());
    assert!(commit(&context.effects.borrow(), &[], &probe).is_some());
    assert!(!probe.log.borrow().is_empty());
}

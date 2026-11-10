use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::{LayoutEnv, ObjSym, ScriptSymbols};
use bald_script_env::Env;
use bald_script_expr::{AssignId, Expr};
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
use std::cell::Cell;

#[test]
fn first_layout_default_ignores_prior_pass_and_insert_source_facts() {
    let sections = Sections::default();
    let name = b"__stack_size";
    let id = AssignId::from_u32(7);
    let expression = Expr::Cond(
        Box::new(Expr::Defined("__stack_size".into())),
        Box::new(Expr::Sym("__stack_size".into())),
        Box::new(Expr::Num(0x2000)),
    );
    for (recorded, assignment) in [
        (false, name.as_slice()),
        (true, name.as_slice()),
        (false, b"__stack_reserve".as_slice()),
        (true, b"__stack_reserve".as_slice()),
    ] {
        let facts = vec![bald_script_early::Defined {
            kind: bald_script_early::FactKind::Defined,
            assignment: Some(id),
            boundary: 1,
            name: name.to_vec(),
            value: recorded,
        }];
        for previous in [0, 0x4000] {
            let previous = FxHashMap::from_iter([(name.to_vec(), previous)]);
            let empty = FxHashMap::default();
            let mut env = LayoutEnv {
                relocatable: false,
                assignment: Some(assignment),
                defined_at: Some((id, &facts)),
                sc: &sections,
                dot: 0,
                dot_section: None,
                syms: &empty,
                sym_sections: &Default::default(),
                previous: Some(ScriptSymbols { values: &previous, sections: &Default::default() }),
                asserts: None,
                body: &Default::default(),
                outsecs: &[],
                placed: &[],
                regions: &[],
                prev: &Default::default(),
                objsyms: &Default::default(),
                relro_end: &Cell::new(None),
                dataseg: &Cell::new(None),
                headers_used: &Cell::new(false),
                prev_relro_len: None,
                headers_size: 0,
                page: 4096,
                empty: &EmptySections::default(),
            };
            assert!(!env.defined(name));
            assert_eq!(bald_script_expr::eval(&expression, &env).unwrap(), 0x2000);
            let current = FxHashMap::from_iter([(name.to_vec(), 0x2000)]);
            env.syms = &current;
            assert!(env.defined(name));
            assert_eq!(bald_script_expr::eval(&expression, &env).unwrap(), 0x2000);
            if recorded {
                let input = FxHashMap::from_iter([(name.to_vec(), ObjSym::Abs(0x8000))]);
                env.syms = &empty;
                env.previous = None;
                env.objsyms = &input;
                assert!(env.defined(name));
                assert_eq!(bald_script_expr::eval(&expression, &env).unwrap(), 0x8000);
            }
        }
    }
}

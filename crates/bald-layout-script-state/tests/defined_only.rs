use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::{LayoutEnv, ObjSym, evaluate_memory_regions};
use bald_script_decls::MemoryRegion;
use bald_script_env::Env;
use bald_script_expr::Expr;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
use std::cell::Cell;

#[test]
fn dso_definition_has_presence_without_numeric_value() {
    let sections = Sections::default();
    let objects = FxHashMap::from_iter([
        (b"provider".to_vec(), ObjSym::DefinedOnly),
        (vec![0xff], ObjSym::DefinedOnly),
        (b"absolute".to_vec(), ObjSym::Abs(7)),
    ]);
    let env = LayoutEnv {
        relocatable: false,
        assignment: None,
        defined_at: None,
        sc: &sections,
        dot: 0,
        dot_section: None,
        syms: &Default::default(),
        sym_sections: &Default::default(),
        previous: None,
        asserts: None,
        body: &Default::default(),
        outsecs: &[],
        placed: &[],
        regions: &[],
        prev: &Default::default(),
        objsyms: &objects,
        relro_end: &Cell::new(None),
        dataseg: &Cell::new(None),
        headers_used: &std::cell::Cell::new(false),
        prev_relro_len: None,
        headers_size: 0,
        page: 4096,
        empty: &EmptySections::default(),
    };
    for name in [b"provider".as_slice(), &[0xff]] {
        assert!(env.defined(name));
        assert_eq!(env.symbol(name), None);
        assert_eq!(env.symbol_section(name), None);
        let defined = Expr::Defined(name.into());
        assert_eq!(bald_script_expr::eval::eval_in_section(&defined, &env, None).unwrap().0, 1);
        let numeric = Expr::Sym(name.into());
        assert!(bald_script_expr::eval::eval_in_section(&numeric, &env, None).is_err());
    }
    assert!(!env.defined(b"missing"));
    assert_eq!(env.symbol(b"absolute"), Some(7));
    assert_eq!(std::mem::size_of::<ObjSym>(), 32);
    let id = bald_script_expr::AssignId::from_u32(7);
    let facts = vec![
        bald_script_early::Defined {
            kind: bald_script_early::FactKind::Defined,
            assignment: Some(id),
            boundary: 1,
            name: b"provider".to_vec(),
            value: false,
        },
        bald_script_early::Defined {
            kind: bald_script_early::FactKind::Provide,
            assignment: Some(id),
            boundary: 1,
            name: b"provider".to_vec(),
            value: true,
        },
    ];
    let env = LayoutEnv { assignment: Some(b"provider"), defined_at: Some((id, &facts)), ..env };
    assert!(!env.defined(b"provider"), "a PROVIDE cannot see its own dynamic placeholder");
    assert!(env.defined(b"absolute"), "ordinary definitions stay visible");
    let previous = FxHashMap::from_iter([(b"provider".to_vec(), 23)]);
    let env = LayoutEnv { syms: &previous, ..env };
    assert!(env.defined(b"provider"), "an earlier assignment has already replaced the placeholder");
    let mut completed = facts.clone();
    completed[0].value = true;
    let env = LayoutEnv {
        assignment: Some(b"have_provider"),
        defined_at: Some((id, &completed)),
        syms: &Default::default(),
        ..env
    };
    assert!(env.defined(b"provider"), "another name still observes the retained DSO definition");
}

#[test]
fn memory_defined_reads_dso_presence_without_requiring_a_number() {
    let sections = Sections::from_parsed(
        vec![],
        vec![],
        vec![],
        vec![MemoryRegion {
            command_index: 0,
            name: "R".into(),
            attributes: None,
            origin: Expr::Defined("provider".into()),
            length: Expr::Num(4096),
        }],
        vec![],
        vec![],
    );
    let symbols = FxHashMap::from_iter([(b"provider".to_vec(), ObjSym::DefinedOnly)]);
    assert_eq!(evaluate_memory_regions(&sections, 4096, &symbols).unwrap()[0].origin, 1);
    assert_eq!(evaluate_memory_regions(&sections, 4096, &Default::default()).unwrap()[0].origin, 0);
}

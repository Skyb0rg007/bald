use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::{LayoutEnv, ObjSym};
use bald_script_expr::Expr;
use bald_script_symbol_types::snapshots::SectionSnapshot;
use std::cell::{Cell, RefCell};

fn arithmetic_error() -> bald_error::Error {
    bald_error::message(bald_error::ErrorKind::MalformedInput, "division by zero in a script expression")
}

#[test]
fn forward_zero_defers_but_settled_zero_remains_an_error() {
    let output = OutputSection {
        mbind_node: 0,
        name: b".data".to_vec().into_boxed_slice(),
        flags: 3,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 4,
        entsize: 0,
        addr: 0,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    };
    let objects = [(b"input".to_vec(), ObjSym::Output(OutputSectionId::from_u32(0), 0))].into_iter().collect();
    let snapshots = Default::default();
    let known = [(b".data".to_vec(), SectionSnapshot::new(0, 0, 4))].into_iter().collect();
    let sections = Default::default();
    let symbols = Default::default();
    let symbol_sections = Default::default();
    let body = Default::default();
    let failures = RefCell::default();
    let relro = Cell::new(None);
    let data = Cell::new(None);
    let empty = EmptySections::default();
    let outputs = [output];
    let mut env = LayoutEnv {
        relocatable: false,
        assignment: Some(b"chosen"),
        defined_at: None,
        sc: &sections,
        dot: 0x400000,
        dot_section: None,
        syms: &symbols,
        sym_sections: &symbol_sections,
        previous: None,
        body: &body,
        asserts: Some(&failures),
        outsecs: &outputs,
        placed: &[false],
        regions: &[],
        prev: &snapshots,
        objsyms: &objects,
        relro_end: &relro,
        dataseg: &data,
        headers_used: &std::cell::Cell::new(false),
        prev_relro_len: None,
        headers_size: 64,
        page: 4096,
        empty: &empty,
    };
    let input = Expr::Sym("input".into());
    assert_eq!(bald_layout_script_early::defer(&input, &env, arithmetic_error()).unwrap().0, 0);
    assert!(bald_layout_script_early::defer(&Expr::Num(0), &env, arithmetic_error()).is_err());
    let unrelated = bald_error::message(bald_error::ErrorKind::MalformedInput, "missing output section");
    assert!(bald_layout_script_early::defer(&input, &env, unrelated).is_err());
    env.assignment = Some(b".");
    assert_eq!(bald_layout_script_early::defer(&input, &env, arithmetic_error()).unwrap().0, env.dot);
    env.placed = &[true];
    assert!(bald_layout_script_early::defer(&input, &env, arithmetic_error()).is_err());
    env.placed = &[false];
    env.prev = &known;
    assert!(bald_layout_script_early::defer(&input, &env, arithmetic_error()).is_err());
    env.prev = &snapshots;
    env.asserts = None;
    assert!(bald_layout_script_early::defer(&input, &env, arithmetic_error()).is_err());

    // Several component fragments can repeat the same overridable default.
    // Expanding all same-name assignments recursively used to branch until
    // depth 256, without ever finishing this ordinary dot-sizing query.
    let source = "__stack_size = DEFINED(__stack_size) ? __stack_size : 0x2000;\n".repeat(8);
    let parsed = bald_script_parse::parse_linking_for(&source, None, false, false).unwrap();
    let assigned = [(b"__stack_size".to_vec(), 0x2000)].into_iter().collect();
    env.sc = parsed.sections.as_ref().unwrap();
    env.syms = &assigned;
    assert!(!bald_layout_script_early::pending_dot(&Expr::Sym("__stack_size".into()), &env));
    assert!(bald_layout_script_early::pending_dot(&input, &env), "an unplaced input must still defer");
}

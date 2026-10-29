use bald_script_decls::MemoryRegion;
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, Sections};

fn sections(lld: bool, at: usize, origin: Expr, commands: Vec<Command>) -> Sections {
    let mut sections = Sections::from_parsed(
        commands,
        vec![],
        vec![],
        vec![MemoryRegion {
            command_index: at,
            name: "R".into(),
            attributes: None,
            origin,
            length: Expr::Num(4096),
        }],
        vec![],
        vec![],
    );
    sections.lld = lld;
    sections
}
fn assignment(provide: bool) -> Command {
    Command::Assign(Assign {
        id: AssignId::from_u32(0),
        name: "foo".into(),
        expr: Expr::Addr(".text".into()),
        overlay_boundary: false,
        provide,
        hidden: false,
    })
}
#[test]
fn defined_tests_presence_without_evaluating_location_dependent_values() {
    for lld in [false, true] {
        for before in [false, true] {
            let sections = sections(
                lld,
                usize::from(before),
                Expr::Defined("foo".into()),
                vec![assignment(false)],
            );
            let result = bald_script_memory::evaluate(&sections, 4096, &|_| None).unwrap();
            assert_eq!(result, vec![(u64::from(!lld || before), 4096)]);
        }
        let sections = sections(lld, 1, Expr::Defined("foo".into()), vec![assignment(true)]);
        assert_eq!(
            bald_script_memory::evaluate(&sections, 4096, &|_| None).unwrap(),
            vec![(0, 4096)]
        );
    }
}
#[test]
fn input_definition_state_does_not_require_absolute_values() {
    for lld in [false, true] {
        let sections = sections(lld, 0, Expr::Defined("input".into()), vec![]);
        assert_eq!(
            bald_script_memory::evaluate_defined(&sections, 4096, &|_| None, &|n| n == b"input")
                .unwrap(),
            vec![(1, 4096)]
        );
    }
}
#[test]
fn current_region_uses_initialized_fields_and_frontend_visibility() {
    let gnu = sections(false, 0, Expr::Length("R".into()), vec![]);
    assert_eq!(
        bald_script_memory::evaluate(&gnu, 4096, &|_| None).unwrap(),
        vec![(u64::MAX, 4096)]
    );
    let lld = sections(true, 0, Expr::Length("R".into()), vec![]);
    assert!(bald_script_memory::evaluate(&lld, 4096, &|_| None).is_err());
    // Recreate the region with LENGTH reading the already initialized ORIGIN.
    let mut gnu = Sections::from_parsed(
        vec![],
        vec![],
        vec![],
        vec![MemoryRegion {
            command_index: 0,
            name: "R".into(),
            attributes: None,
            origin: Expr::Num(8192),
            length: Expr::Origin("R".into()),
        }],
        vec![],
        vec![],
    );
    assert_eq!(
        bald_script_memory::evaluate(&gnu, 4096, &|_| None).unwrap(),
        vec![(8192, 8192)]
    );
    gnu.lld = true;
    assert!(bald_script_memory::evaluate(&gnu, 4096, &|_| None).is_err());
}

#[test]
fn lld_cli_definitions_are_declared_before_memory_without_forcing_values() {
    for lld in [false, true] {
        for at in [0, 1] {
            let mut script = sections(
                lld,
                at,
                Expr::Defined("foo".into()),
                vec![assignment(false)],
            );
            script.command_line_definitions.record([b"foo".to_vec()]);
            let expected = 1;
            assert_eq!(
                bald_script_memory::evaluate(&script, 4096, &|_| None).unwrap(),
                vec![(expected, 4096)]
            );
            let mut no_assignment = sections(lld, 0, Expr::Defined("foo".into()), vec![]);
            no_assignment
                .command_line_definitions
                .record([b"foo".to_vec()]);
            assert_eq!(
                bald_script_memory::evaluate(&no_assignment, 4096, &|_| None).unwrap(),
                vec![(u64::from(lld), 4096)]
            );
        }
    }
}

use bald_input_script::provide::Capture;
use bald_input_script::{ImplicitScript, directives, parse};
use bald_script_expr::AssignId;
use bald_script_sections::{Command, Sections};

fn sections(text: &str) -> Sections {
    parse(text.as_bytes(), None).unwrap().unwrap().sections.unwrap()
}

#[test]
fn later_implicit_provider_keeps_its_identity_after_an_explicit_same_name_and_cli_shift() {
    for cli_shift in [false, true] {
        let initial = sections("PROVIDE(target = 2048);");
        let mut parsed = parse(b"PROVIDE(target = 78);", None).unwrap().unwrap();
        let source = ImplicitScript { position: 2, load_position: 2, ..directives("later.ld", &mut parsed).unwrap() };
        let mut capture = Capture::default();
        capture.pending(0, &source);
        capture.before_append(Some(&initial));
        let mut final_sections = sections(if cli_shift {
            "cli = 1; PROVIDE(target = 2048); PROVIDE(target = 78);"
        } else {
            "PROVIDE(target = 2048); PROVIDE(target = 78);"
        });
        final_sections.edit_commands(|commands| {
            for (id, command) in commands.iter_mut().enumerate() {
                if let Command::Assign(assign) = command {
                    assign.id = AssignId::from_u32(id as u32);
                }
            }
        });
        final_sections.cli_defined.set_positions(if cli_shift { vec![0, 1, 2] } else { vec![1, 2] });
        let mut order = None;
        capture.finish(Some(&final_sections), &mut order).unwrap();
        let order = order.unwrap();
        let provider = &order.gnu_provides[0];
        let expected = 1 + u32::from(cli_shift);
        assert_eq!(provider.assignment, AssignId::from_u32(expected));
        assert_eq!(provider.position, 2);
    }
}

#[test]
fn earlier_implicit_provider_precedes_the_explicit_script_in_the_replayed_program() {
    let initial = sections("PROVIDE(target = 2048);");
    let mut parsed = parse(b"PROVIDE(target = 78);", None).unwrap().unwrap();
    let source = ImplicitScript { position: 0, load_position: 0, ..directives("earlier.ld", &mut parsed).unwrap() };
    let mut capture = Capture::default();
    capture.pending(0, &source);
    capture.before_append(Some(&initial));
    let mut replayed = sections("PROVIDE(target = 78); PROVIDE(target = 2048);");
    replayed.cli_defined.set_positions(vec![0, 1]);
    let mut order = None;
    capture.finish(Some(&replayed), &mut order).unwrap();
    let order = order.unwrap();
    assert_eq!(order.gnu_provides[0].assignment, replayed.symbol_assignments().next().unwrap().id);
    assert_eq!(order.gnu_provides[0].position, 0);
}

#[test]
fn earlier_implicit_provider_survives_a_full_script_without_position_metadata() {
    let initial = sections("SECTIONS { .text : { *(.text) } other = 1; }");
    let mut parsed = parse(b"PROVIDE(target = 78);", None).unwrap().unwrap();
    let source = directives("earlier.ld", &mut parsed).unwrap();
    let mut capture = Capture::default();
    capture.pending(0, &source);
    capture.before_append(Some(&initial));
    let replayed = sections("PROVIDE(target = 78); SECTIONS { .text : { *(.text) } other = 1; }");
    let mut order = None;
    capture.finish(Some(&replayed), &mut order).unwrap();
    let order = order.unwrap();
    assert_eq!(order.gnu_provides[0].assignment, replayed.symbol_assignments().next().unwrap().id);
}

use bald_script_inserts::{dot_owns_address, needs_reflow};
use bald_script_parse::parse;
use bald_script_sections::{Command, Sections};

fn script(text: &str) -> Sections {
    parse(text).unwrap().sections.unwrap()
}

#[test]
fn assignments_without_following_output_preserve_builtin_geometry() {
    let mut implicit = script("SECTIONS { PROVIDE(pv = pt); }");
    implicit.default_precedes = true;
    implicit.inserts.push(bald_script_decls::Insert {
        start: 0,
        after: true,
        section: Default::default(),
        end: implicit.commands().len(),
    });
    assert!(!needs_reflow(&implicit));
    assert!(!needs_reflow(&script(
        "SECTIONS { marker = 5; } INSERT AFTER .text;"
    )));
    let trailing = script(
        "SECTIONS { .probe : { *(.payload) . += 3; LONG(SIZEOF(.probe)); } outside = SIZEOF(.probe); } INSERT AFTER .text;",
    );
    assert!(!needs_reflow(&trailing));
}

#[test]
fn incoming_leading_assignments_keep_reflow_and_group_ownership() {
    for body in [
        "begin = .;",
        "begin = .; middle = begin + 16; . += middle - begin; end = .;",
    ] {
        for anchor in ["BEFORE .text", "BEFORE .data", "BEFORE .bss", "AFTER .data"] {
            let mut sections = script(&format!(
                "SECTIONS {{ {body} .inserted : {{ *(.payload) }} after = .; }} INSERT {anchor};"
            ));
            assert!(needs_reflow(&sections));
            let output = sections
                .commands()
                .iter()
                .position(|command| matches!(command, Command::Output(_)))
                .unwrap();
            assert!(dot_owns_address(&sections, output));
            sections.lld = true;
            assert!(!needs_reflow(&sections));
        }
    }
}

#[test]
fn prepended_cli_assignment_does_not_position_insert_output() {
    let mut sections = script("SECTIONS { .inserted : { *(.payload) } } INSERT AFTER .text;");
    let assignment = script("SECTIONS { marker = 5; }").commands()[0].clone();
    sections.edit_commands(|commands| commands.insert(0, assignment));
    sections.inserts[0].start += 1;
    sections.inserts[0].end += 1;
    assert!(!dot_owns_address(&sections, 1));
    assert!(!needs_reflow(&sections));
}

#[test]
fn explicit_geometry_still_requires_convergence_without_leading_assignments() {
    assert!(needs_reflow(&script(
        "SECTIONS { .inserted 0x403000 : { *(.payload) } } INSERT AFTER .text;"
    )));
    assert!(needs_reflow(&script(
        "MEMORY { RAM (rwx) : ORIGIN = 0x403000, LENGTH = 0x10000 } SECTIONS { .inserted : { *(.payload) } > RAM } INSERT AFTER .text;"
    )));
}

#[test]
fn top_level_dot_keeps_the_existing_default_geometry_replay() {
    for body in [". += 0x1000;", ".inserted : { *(.payload) } . += 0x1000;"] {
        assert!(needs_reflow(&script(&format!(
            "SECTIONS {{ {body} }} INSERT AFTER .text;"
        ))));
    }
}

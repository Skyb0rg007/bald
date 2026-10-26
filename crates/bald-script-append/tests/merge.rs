use bald_script_append::append;
use bald_script_parse::parse;
use bald_script_sections::{Command, Place, SecCommand};

#[test]
fn explicit_script_precedes_positional_commands_and_ids_remain_unique() {
    let before = parse("MEMORY { first : ORIGIN = 0x400000, LENGTH = 0x1000 } SECTIONS { a = 1; .main : { KEEP(*(.text)) LONG(1) b = .; } >first }").unwrap().sections.unwrap();
    let after = parse("MEMORY { second : ORIGIN = 0x800000, LENGTH = 0x1000 } SECTIONS { c = 2; .later : AT(0x900000) { *(.text .unusual) LONG(2) d = .; } >second }").unwrap().sections.unwrap();
    let merged = append(before, after);
    assert!(matches!(
        merged.place("e.o", b".text", 6),
        Some(Place::Into {
            name: b".main",
            keep: true,
            ..
        })
    ));
    assert!(matches!(
        merged.place("e.o", b".unusual", 6),
        Some(Place::Into {
            name: b".later",
            ..
        })
    ));
    assert_eq!(merged.regions().len(), 2);
    assert!(merged.output(b".later").unwrap().at.is_some());
    let mut assignments = Vec::new();
    let mut data = Vec::new();
    for command in &merged.commands {
        match command {
            Command::Assign(assign) => assignments.push(assign.id),
            Command::Output(output) => {
                for item in &output.body {
                    match item {
                        SecCommand::Assign(assign) => assignments.push(assign.id),
                        SecCommand::Data(value) => data.push(value.id),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    assignments.sort();
    assignments.dedup();
    data.sort();
    data.dedup();
    assert_eq!(assignments.len(), 4);
    assert_eq!(data.len(), 2);
}

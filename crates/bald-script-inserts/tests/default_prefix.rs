use bald_script_inserts::default_prefix;
use bald_script_parse::parse;
use bald_script_sections::Command;

#[test]
fn default_prefix_follows_group_ownership_rather_than_script_count() {
    for (source, names) in [
        (
            "SECTIONS { .bar : { *(.bar) } } INSERT AFTER .foo; SECTIONS { .foo : { *(.foo) } } INSERT AFTER .text;",
            &[".foo", ".bar"][..],
        ),
        (
            "SECTIONS { .bar : { *(.bar) } } INSERT AFTER .foo; SECTIONS { .foo : { *(.foo) } } INSERT AFTER .baz; SECTIONS { .baz : { *(.baz) } } INSERT AFTER .qux; SECTIONS { .qux : { *(.qux) } } INSERT AFTER .text;",
            &[".foo", ".qux", ".bar", ".baz"][..],
        ),
    ] {
        let mut sections = parse(source).unwrap().sections.unwrap();
        sections.default_precedes = true;
        default_prefix::apply(&mut sections).unwrap();
        let actual: Vec<_> =
            sections.commands().iter().filter_map(Command::output).map(|o| o.name.as_bytes()).collect();
        assert_eq!(actual, names.iter().map(|name| name.as_bytes()).collect::<Vec<_>>());
        assert_eq!(sections.inserts[0].section.as_bytes(), b".text");
        assert!(sections.inserts.last().unwrap().section.is_empty());
    }
    for source in [
        "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .text;",
        "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .text; SECTIONS { .bar : { *(.bar) } } INSERT AFTER .foo;",
        "SECTIONS { .bar : { *(.bar) } } INSERT AFTER .missing; SECTIONS { .foo : { *(.foo) } } INSERT AFTER .text;",
        "SECTIONS { .bar : { *(.bar) } } INSERT AFTER .foo; SECTIONS { .foo : { *(.foo) } } INSERT AFTER .baz; SECTIONS { .baz : { *(.baz) } } INSERT AFTER .text;",
    ] {
        let mut sections = parse(source).unwrap().sections.unwrap();
        sections.default_precedes = true;
        assert!(default_prefix::apply(&mut sections).is_err());
    }
}

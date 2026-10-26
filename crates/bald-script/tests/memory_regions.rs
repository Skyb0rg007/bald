use bald_script_expr::Expr;
fn parse(text: &str) -> bald_script_types::Script {
    bald_script::parse(text).unwrap()
}

#[test]
fn memory_regions_and_load_addresses_parse() {
    let s = parse(
        "MEMORY {
           flash (rx) : ORIGIN = 0x08000000, LENGTH = 512K
           ram  (rwx) : org = 0x20000000, len = 128K
         }
         SECTIONS {
           .text : { *(.text*) } > flash
           .data : { *(.data*) } > ram AT> flash
           .fixed : AT(0x1000) { *(.fixed) }
           .bss (NOLOAD) : { *(.bss*) } > ram
         }",
    );
    let sec = s.sections.unwrap();
    assert_eq!(sec.regions().len(), 2);
    assert_eq!(sec.regions()[1].name, "ram");
    // Unassigned executable/read-only sections select the first `rx`
    // region; writable initialized and NOBITS sections skip it and select
    // `rwx`.
    assert_eq!(
        sec.implicit_region(false, true, true, true),
        Some(b"flash".as_slice())
    );
    assert_eq!(
        sec.implicit_region(false, true, false, true),
        Some(b"flash".as_slice())
    );
    assert_eq!(
        sec.implicit_region(true, true, false, true),
        Some(b"ram".as_slice())
    );
    assert_eq!(
        sec.implicit_region(true, true, false, false),
        Some(b"ram".as_slice())
    );
    let data = sec.output(b".data").unwrap();
    assert_eq!(data.region.as_deref(), Some(b"ram".as_slice()));
    assert_eq!(data.lma_region.as_deref(), Some(b"flash".as_slice()));
    assert_eq!(sec.output(b".fixed").unwrap().at, Some(Expr::Num(0x1000)));
    assert!(sec.output(b".bss").unwrap().noload);
}

#[test]
fn negated_memory_attributes_exclude_executable_sections() {
    let s = parse(
        "MEMORY {
           ram (w!x) : ORIGIN = 0x20000, LENGTH = 64K
           rom (rx)  : ORIGIN = 0x10000, LENGTH = 64K
         }
         SECTIONS { .text : { *(.text) } }",
    );
    let sec = s.sections.unwrap();
    assert_eq!(
        sec.implicit_region(false, true, true, true),
        Some(b"rom".as_slice())
    );
    assert_eq!(
        sec.implicit_region(true, true, false, true),
        Some(b"ram".as_slice())
    );
    assert_eq!(
        sec.implicit_region(true, true, false, false),
        Some(b"ram".as_slice())
    );
    assert_eq!(
        sec.implicit_region(true, true, true, true),
        Some(b"rom".as_slice())
    );
}

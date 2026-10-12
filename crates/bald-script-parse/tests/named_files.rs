use bald_script_parse::parse;

/// ld loads the files input specs name literally; `SORT(CONSTRUCTORS)`
/// in its own scripts is a keyword, not one of them.
#[test]
fn constructors_are_not_named_files() {
    let script =
        parse("SECTIONS { .data : { *(.data) SORT(CONSTRUCTORS) CONSTRUCTORS b.o(.data) } }")
            .unwrap()
            .sections
            .unwrap();
    assert_eq!(script.named_files(), ["b.o"]);
}

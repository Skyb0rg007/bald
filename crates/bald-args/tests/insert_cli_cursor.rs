use bald_args::parse;
use std::ops::ControlFlow;
#[test]
fn trailing_cli_definition_stays_outside_insert_group() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("i.ld");
    std::fs::write(&p, "SECTIONS { .ins : { BYTE(1) } } INSERT AFTER .text;").unwrap();
    let ControlFlow::Continue(mut a) =
        parse(["-T", p.to_str().unwrap(), "--defsym=v=.", "a.o"].into_iter()).unwrap()
    else {
        panic!()
    };
    bald_args_script::apply_implicit_scripts(&mut a.common, &mut a.elf, Vec::new()).unwrap();
    let s = a.elf.script.script_sections.as_ref().unwrap();
    assert_eq!(s.inserts[0].end, 1);
    assert_eq!(s.insert_trailing(), 1..2);
}

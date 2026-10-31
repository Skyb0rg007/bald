use bald_layout_script_types::ScriptBindings;

#[test]
fn repeated_class_selectors_keep_the_first_storage_owner() {
    let script = bald_script_parse::parse_linking_for(
        "SECTIONS { CLASS(c) { *(.a*) } .one : { KEEP(CLASS(c)) } .two : { CLASS(c) } }",
        None,
        false,
        true,
    )
    .unwrap()
    .sections
    .unwrap();
    let rank = script.classes.as_ref().unwrap()[b"c".as_slice()].inputs[0].rank;
    let bindings = ScriptBindings::new(Some(&script));
    let command = bindings.command(rank).unwrap();
    assert_eq!(
        script.commands()[command].output().unwrap().name.as_bytes(),
        b".one"
    );
}

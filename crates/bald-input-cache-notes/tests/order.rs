#[test]
fn dependency_notes_keep_the_original_open_order() {
    let mut notes = ["a.o", "z.o", "m.o", "a.o"];
    bald_input_cache_notes::sort_notes(&mut notes, &[], |path| path);
    assert_eq!(notes, ["a.o", "a.o", "m.o", "z.o"]);
    let order = ["z.o", "a.o", "m.o"].map(std::path::PathBuf::from);
    bald_input_cache_notes::sort_notes(&mut notes, &order, |path| path);
    assert_eq!(notes, ["z.o", "a.o", "a.o", "m.o"]);
}

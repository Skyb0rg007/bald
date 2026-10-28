use bald_elf_replace_spans::Spans;

#[test]
fn empty_input_sections_never_own_a_neighbours_first_byte() {
    let spans = Spans::new([(0x2000, 0), (0x3000, 16), (0x4000, 0)]);
    assert!(!spans.contains(0x2000));
    assert!(spans.contains(0x3000));
    assert!(spans.contains(0x300f));
    assert!(!spans.contains(0x3010));
    assert!(!spans.contains(0x4000));
}

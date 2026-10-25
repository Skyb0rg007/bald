use bald_elf64_view::select_symtab_companion;

#[test]
fn companion_selection_keeps_the_selected_symbol_table_owner_in_any_order() {
    for owners in [[7, 3, 9], [3, 9, 7], [9, 7, 3]] {
        let mut current = None;
        for owner in owners {
            if select_symtab_companion(None, current, owner) {
                current = Some(owner);
            }
        }
        assert_eq!(current, Some(3));
        assert!(!select_symtab_companion(Some(3), current, 7));
        assert!(!select_symtab_companion(Some(3), current, 3));
        assert!(select_symtab_companion(Some(3), None, 3));
        assert!(!select_symtab_companion(Some(3), None, 7));
    }
}

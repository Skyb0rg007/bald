use bald_input_storage::LinkStorage;
use bald_lto_comdat::object::{bytes, holder};

#[test]
fn ownership_has_no_global_symbols_or_allocated_sections() {
    let storage = LinkStorage::new();
    let file = holder(&storage, &[b"sig", b"foo"]).unwrap();
    assert_eq!(file.comdat_groups.len(), 2);
    assert!(file.comdat_groups.iter().all(|g| g.comdat && g.members.is_empty()));
    assert_eq!(file.symbols.len(), file.first_global);
    assert!(file.sections.iter().all(|s| s.sh_flags & 2 == 0));
}

#[test]
fn extended_section_numbers_preserve_every_owner() {
    let storage = LinkStorage::new();
    let names: Vec<_> = (0..65_280).map(|i| format!("group{i}")).collect();
    let keys: Vec<_> = names.iter().map(|name| name.as_bytes()).collect();
    let file = holder(&storage, &keys).unwrap();
    assert_eq!(file.comdat_groups.len(), keys.len());
}

#[test]
fn embedded_nul_is_refused() {
    assert!(bytes(&[b"bad\0name"]).is_err());
}

#[test]
fn anchors_exist_only_for_missing_ir_winners_with_native_contenders() {
    use bald_lto_abi::{LDPK_WEAKDEF, PluginSym};
    use bald_lto_comdat::{IrInput, NativeInput, Place, Selection};
    let storage = LinkStorage::new();
    let native = holder(&storage, &[b"group"]).unwrap();
    let symbols = [PluginSym { name: b"foo".to_vec(), kind: LDPK_WEAKDEF, visibility: 0, size: 4, has_comdat: true }];
    let keys = [(0, b"group".to_vec())];
    let ir = [IrInput { position: Place::at(1), symbols: &symbols, keys: &keys }];
    let alone = Selection::new(storage.name_hash().keys(), &[], &ir, false).unwrap();
    assert!(alone.missing(&[], &ir).is_empty());
    let candidates = [NativeInput { position: Place::at(2), object: native }];
    let selected = Selection::new(storage.name_hash().keys(), &candidates, &ir, false).unwrap();
    assert!(!selected.ir_lost(0, 0));
    assert!(selected.native_lost(&candidates[0]));
    assert_eq!(selected.missing(&[], &ir), [b"group".as_slice()]);
    assert!(selected.missing(&[native], &ir).is_empty());
    let earlier = [NativeInput { position: Place::at(0), object: native }];
    let selected = Selection::new(storage.name_hash().keys(), &earlier, &ir, false).unwrap();
    assert!(selected.ir_lost(0, 0));
    assert!(!selected.native_lost(&earlier[0]));
    assert!(selected.missing(&[], &ir).is_empty());
}

#[test]
fn plugin_added_native_group_is_outside_original_ir_selection() {
    let storage = LinkStorage::new();
    let selected = bald_lto_comdat::Selection::new(storage.name_hash().keys(), &[], &[], true).unwrap();
    let added = holder(&storage, &[b"late-plugin-native-group"]).unwrap();
    assert!(selected.native_ir_mask(added).is_none());
}

#[test]
fn ir_signature_length_filter_preserves_word_boundaries_and_long_names() {
    use bald_lto_abi::{LDPK_WEAKDEF, PluginSym};
    use bald_lto_comdat::{IrInput, Place, Selection};
    let storage = LinkStorage::new();
    let symbols: Vec<_> = [0, 1, 63, 64, 65, 127, 128, 191, 192, 255, 256, 257, 321]
        .into_iter()
        .map(|length| PluginSym {
            name: vec![b'x'; length],
            kind: LDPK_WEAKDEF,
            visibility: 0,
            size: 4,
            has_comdat: true,
        })
        .collect();
    let ir = [IrInput { position: Place::at(0), symbols: &symbols, keys: &[] }];
    let selected = Selection::new(storage.name_hash().keys(), &[], &ir, true).unwrap();
    for symbol in &symbols {
        assert!(selected.ir_signature(storage.name_hash().keys(), &symbol.name));
        let mut other = symbol.name.clone();
        if let Some(first) = other.first_mut() {
            *first = b'y';
            assert!(!selected.ir_signature(storage.name_hash().keys(), &other));
        }
    }
    // An unset short length rejects quickly; a long absent length must still
    // perform an exact lookup rather than wrapping into the short bitset.
    for length in [2, 66, 129, 193, 254, 320, 577] {
        assert!(!selected.ir_signature(storage.name_hash().keys(), &vec![b'x'; length]));
    }
}

#[test]
fn gnu_group_load_order_is_independent_of_symbol_positions_and_mask_identity() {
    use bald_lto_abi::{LDPK_WEAKDEF, PluginSym};
    use bald_lto_comdat::{IrInput, NativeInput, Place, Selection};
    let storage = LinkStorage::new();
    let object = holder(&storage, &[b"group"]).unwrap();
    let symbols = [PluginSym { name: b"foo".to_vec(), kind: LDPK_WEAKDEF, visibility: 0, size: 4, has_comdat: true }];
    let keys = [(0, b"group".to_vec())];
    let native = [NativeInput { position: Place::at(2), object }];
    let ir = [IrInput { position: Place { index: 0, extracted: 2 }, symbols: &symbols, keys: &keys }];
    // An earlier archive's member arrives only on the group rescan, after
    // the eager native input at physical position 2.
    let selected = Selection::new_ordered(storage.name_hash().keys(), &native, &ir, false, Some(&[2, 0, 1])).unwrap();
    assert!(selected.ir_lost(0, 0));
    assert!(!selected.native_lost(&native[0]));
    assert!(selected.native_mask(NativeInput { position: Place::at(2), object }).unwrap().is_none());
    // If the same member arrives before the eager input, it owns the group;
    // native masks must still use its physical identity rather than rank.
    let selected = Selection::new_ordered(storage.name_hash().keys(), &native, &ir, false, Some(&[0, 1, 2])).unwrap();
    assert!(!selected.ir_lost(0, 0));
    assert!(selected.native_lost(&native[0]));
    assert!(selected.native_mask(NativeInput { position: Place::at(2), object }).unwrap().is_some());
}

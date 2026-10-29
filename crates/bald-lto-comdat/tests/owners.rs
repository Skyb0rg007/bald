use bald_input_storage::LinkStorage;
use bald_lto_comdat::object::{bytes, holder};

#[test]
fn ownership_has_no_global_symbols_or_allocated_sections() {
    let storage = LinkStorage::new();
    let file = holder(&storage, &[b"sig", b"foo"]).unwrap();
    assert_eq!(file.comdat_groups.len(), 2);
    assert!(
        file.comdat_groups
            .iter()
            .all(|g| g.comdat && g.members.is_empty())
    );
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
    let symbols = [PluginSym {
        name: b"foo".to_vec(),
        kind: LDPK_WEAKDEF,
        visibility: 0,
        size: 4,
        has_comdat: true,
    }];
    let keys = [(0, b"group".to_vec())];
    let ir = [IrInput {
        position: Place::at(1),
        symbols: &symbols,
        keys: &keys,
    }];
    let alone = Selection::new(storage.name_hash().keys(), &[], &ir, false).unwrap();
    assert!(alone.missing(&[], &ir).is_empty());
    let candidates = [NativeInput {
        position: Place::at(2),
        object: native,
    }];
    let selected = Selection::new(storage.name_hash().keys(), &candidates, &ir, false).unwrap();
    assert!(!selected.ir_lost(0, 0));
    assert!(selected.native_lost(&candidates[0]));
    assert_eq!(selected.missing(&[], &ir), [b"group".as_slice()]);
    assert!(selected.missing(&[native], &ir).is_empty());
    let earlier = [NativeInput {
        position: Place::at(0),
        object: native,
    }];
    let selected = Selection::new(storage.name_hash().keys(), &earlier, &ir, false).unwrap();
    assert!(selected.ir_lost(0, 0));
    assert!(!selected.native_lost(&earlier[0]));
    assert!(selected.missing(&[], &ir).is_empty());
}

#[test]
fn plugin_added_native_group_is_outside_original_ir_selection() {
    let storage = LinkStorage::new();
    let selected =
        bald_lto_comdat::Selection::new(storage.name_hash().keys(), &[], &[], true).unwrap();
    let added = holder(&storage, &[b"late-plugin-native-group"]).unwrap();
    assert!(selected.native_ir_mask(added).is_none());
}

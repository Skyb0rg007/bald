use bald_input_types::GlobalId;
use bald_layout_types::ImportKind;
use bald_reloc_scan_loop::demands::Demands;

#[test]
fn import_filter_keeps_every_global_kind_pair_distinct() {
    let kinds = [
        ImportKind::WeakCodeZero,
        ImportKind::Direct,
        ImportKind::Got,
        ImportKind::Tls,
        ImportKind::PltCall,
        ImportKind::AbsRef,
        ImportKind::Size,
        ImportKind::TextWord,
        ImportKind::NotextDirect,
        ImportKind::PltAddress,
    ];
    let mut demands = Demands::new();
    demands.filter_imports();
    let mut expected = Vec::new();
    for index in 0..4 {
        for kind in kinds {
            let global = GlobalId::from_usize_unchecked(index);
            expected.push((global, kind));
            demands.import(global, kind);
            demands.import(global, kind);
        }
    }
    assert!(demands.imports == expected, "kind bits must not alias another global or kind");
}

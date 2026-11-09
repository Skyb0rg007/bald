use bald_link_lto_plugin::generated::{Metadata, Objects};
use bald_lto_abi::IrFacts;

#[test]
fn only_completed_metadata_verifies_original_ir_names_without_allocating_empty_facts() {
    let mut objects = Objects::default();
    assert!(objects.ir().is_none());
    objects.metadata = Some(Box::new(Metadata {
        insertion_symbols: Vec::new(),
        ir: None,
        reads: None,
        library_rescan: Some(1),
        rescan_original: false,
        references: vec!["called".into()],
        script_provided: None,
        script_symbols: Vec::new(),
        undefined: vec!["called".into()],
        version_definitions: Vec::new(),
    }));
    let empty = objects.ir().unwrap();
    assert!(empty.definitions.is_empty() && empty.weak_undefined.is_empty());
    assert!(std::ptr::eq(empty, objects.ir().unwrap()));
    assert!(objects.metadata.as_ref().unwrap().ir.is_none(), "empty facts borrow a static value");
    objects.metadata.as_mut().unwrap().ir = Some(Box::new(IrFacts {
        definitions: vec![(b"settled".to_vec(), 0)],
        weak_undefined: Vec::new(),
        ..Default::default()
    }));
    assert_eq!(objects.ir().unwrap().definitions[0].0, b"settled");
}

use bald_wasm_types::table_type::TableType;
use bald_wasm_types::types::InputTypes;
#[test]
fn symbol_resolution_uses_element_type_and_address_width_not_limits() {
    let declaration = TableType {
        element: 0x6f,
        wide: false,
        minimum: 0,
        maximum: None,
    };
    let mut definition = TableType {
        minimum: 7,
        maximum: Some(12),
        ..declaration.clone()
    };
    let types = InputTypes::default();
    assert!(declaration.compatible(&definition, "table", &types, &types));
    definition.wide = true;
    assert!(!declaration.compatible(&definition, "table", &types, &types));
    definition.wide = false;
    definition.element = 0x70;
    assert!(!declaration.compatible(&definition, "table", &types, &types));
}

use bald_coff::CoffObject;
use bald_coff_archive::{IMPORT_TYPE_CODE, IMPORT_TYPE_DATA, ShortImport};
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use bald_pe_driver_paths::inputs::retain_optional_definitions;

fn imported(name: &str, kind: u16) -> ShortImport {
    ShortImport {
        machine: 0x8664,
        dll: "plugin.dll".into(),
        name: name.into(),
        import_name: name.into(),
        import_type: kind,
        name_type: 1,
        direct_dll: false,
        ordinal_or_hint: 0,
        library: "plugin.lib".into(),
        member: (1, 100),
    }
}

#[test]
fn selected_optional_import_roots_survive_gc_without_hardening_missing_names() {
    let bytes = bald_pe_driver_directives::object(0x8664, &[]).unwrap();
    let storage = LinkStorage::new();
    let context = InputContext::new(&storage, Default::default(), false, false, None);
    let mut objects = vec![CoffObject::parse("main.obj", &bytes).unwrap()];
    let imports = [imported("plugin", IMPORT_TYPE_CODE), imported("data", IMPORT_TYPE_DATA)];
    let roots = [b"plugin".to_vec(), b"__imp_data".to_vec(), b"data".to_vec(), b"missing".to_vec()];
    retain_optional_definitions(&context, &mut objects, &imports, &roots).unwrap();
    assert_eq!(objects.len(), 2);
    assert_eq!(objects[0].name, "<command line>");
    assert_eq!(
        objects[0].directive_values(bald_coff_directive_option::DirectiveOption::Include).collect::<Vec<_>>(),
        [b"plugin".as_slice(), b"__imp_data"]
    );
    assert_eq!(objects[1].name, "main.obj");
    let mut objects = vec![CoffObject::parse("main.obj", &bytes).unwrap()];
    retain_optional_definitions(&context, &mut objects, &imports, &[b"missing".to_vec()]).unwrap();
    assert_eq!(objects.len(), 1);
    let mut objects = Vec::new();
    retain_optional_definitions(&context, &mut objects, &imports, &roots).unwrap();
    assert_eq!(objects.len(), 1, "an import-only /dll /noentry link still retains its optional roots");
    assert_eq!(objects[0].header.machine, 0x8664);
    assert_eq!(
        objects[0].directive_values(bald_coff_directive_option::DirectiveOption::Include).collect::<Vec<_>>(),
        [b"plugin".as_slice(), b"__imp_data"]
    );
    let mut objects = Vec::new();
    retain_optional_definitions(&context, &mut objects, &imports, &[b"missing".to_vec()]).unwrap();
    assert!(objects.is_empty(), "a missing optional name cannot synthesize a machine or an ordinary input");
}

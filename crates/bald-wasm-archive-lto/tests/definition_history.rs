use bald_llvm_wasm_metadata::wasm_metadata::{COMDAT, Metadata};
use bald_wasm_archive_lto::{imports::defined_before_constraints, stubs::comdat_order};
use bald_wasm_lto::lto::Lto;
use bald_wasm_object::object::{Import, Object, Symbol};
use bald_wasm_options::Options;
use hashbrown::HashMap;
use std::borrow::Cow;

fn input(flags: u32) -> Metadata<'static> {
    Metadata {
        adapter_symbols_ordered: true,
        triple: b"wasm32-unknown-unknown".to_vec(),
        linker_options: Vec::new(),
        symbols: vec![(Cow::Borrowed(b"hook"), flags)],
    }
}

#[test]
fn a_later_comdat_does_not_override_an_earlier_non_comdat_weak_definition() {
    let opts = Options::default();
    let mut lto = Lto::new();
    for (name, flags) in [("weak.bc", 0x300), ("inline.bc", 0x300 | COMDAT)] {
        lto.add_metadata(name, b"", input(flags), &opts).unwrap();
    }
    let mut first = HashMap::from([("hook".to_owned(), Some(0))]);
    comdat_order(&lto, &[0, 1], &mut first);
    assert_eq!(first["hook"], Some(0));
    comdat_order(&lto, &[1, 0], &mut first);
    assert_eq!(first["hook"], Some(1), "a COMDAT met first still owns its symbol");
    first.insert("hook".to_owned(), None);
    comdat_order(&lto, &[1, 0], &mut first);
    assert_eq!(first["hook"], None, "an earlier native definition remains first");
}

fn object(name: &str, module: &'static str) -> Object<'static> {
    Object {
        name: name.into(),
        imports: vec![Import { module, name: "hook", ty: 0 }],
        import_constraints: if module == "env" { vec![] } else { vec![0] },
        symbols: vec![Symbol { name: "hook", kind: 0, flags: 0x10, index: 0, offset: 0, size: 0, alignment: 0 }],
        ..Object::default()
    }
}

#[test]
fn only_declarations_after_the_original_ir_definition_drop_import_constraints() {
    let mut lto = Lto::new();
    lto.add_metadata("definition.bc", b"", input(0x100), &Options::default()).unwrap();
    let order = HashMap::from([("first.o".to_owned(), 0), ("definition.bc".to_owned(), 1), ("later.o".to_owned(), 2)]);
    for module in ["env", "custom"] {
        let mut objects = [object("first.o", module), object("later.o", "custom")];
        defined_before_constraints(&mut objects, &[true, true], &lto, &order);
        assert!(objects[0].redirected_imports.is_empty());
        assert_eq!(objects[1].redirected_imports, [0]);
        assert_eq!(objects[1].imports[0].module, "custom", "input attributes remain intact");
    }
    let mut objects = [object("later.o", "custom")];
    defined_before_constraints(&mut objects, &[false], &lto, &order);
    assert!(objects[0].redirected_imports.is_empty(), "inactive inputs introduce no constraints");
    lto.remove(0);
    defined_before_constraints(&mut objects, &[true], &lto, &order);
    assert!(objects[0].redirected_imports.is_empty(), "retired IR cannot leave binding history");
}

use bald_llvm_wasm_metadata::wasm_metadata::Metadata;
use bald_wasm_archive_lto::stubs::strong_references;
use bald_wasm_lto::lto::Lto;
use bald_wasm_object::object::{Import, Object, Symbol};
use bald_wasm_options::Options;
use std::borrow::Cow;

fn input(flags: u32) -> Metadata<'static> {
    Metadata {
        adapter_symbols_ordered: true,
        triple: b"wasm32-unknown-unknown".to_vec(),
        linker_options: Vec::new(),
        symbols: vec![(Cow::Borrowed(b"hook"), flags)],
    }
}

fn object(kind: u8) -> Object<'static> {
    let mut object = Object { name: "native.o".into(), ..Object::default() };
    let imports = match kind {
        0 => &mut object.imports,
        2 => &mut object.globals,
        4 => &mut object.tag_imports,
        5 => &mut object.tables,
        _ => &mut object.imports,
    };
    imports.extend([
        Import { module: "env", name: "unrelated", ty: 7 },
        Import { module: "custom", name: "hook_alias", ty: 11 },
    ]);
    object.symbols.push(Symbol { kind, flags: 0x11, index: 1, offset: 0, size: 0, alignment: 0, name: "hook" });
    object
}

#[test]
fn original_strong_ir_reference_survives_absent_generated_use_without_mutating_native() {
    let opts = Options::default();
    for kind in [0, 1, 2, 4, 5] {
        let mut lto = Lto::new();
        lto.add_metadata("strong.bc", b"", input(0x400), &opts).unwrap();
        let objects = [object(kind), object(kind)];
        let declarations = strong_references(&lto, &objects, &[true, true]);
        assert_eq!(declarations.len(), 1, "duplicate weak declarations share one binding");
        let declaration = &declarations[0];
        assert_eq!(declaration.symbols.len(), 1);
        let symbol = &declaration.symbols[0];
        assert!(symbol.undefined());
        assert!(!symbol.weak());
        assert_eq!(symbol.name, "hook");
        if kind != 1 {
            let imports = match kind {
                0 => &declaration.imports,
                2 => &declaration.globals,
                4 => &declaration.tag_imports,
                5 => &declaration.tables,
                _ => unreachable!(),
            };
            assert_eq!(symbol.index, 0);
            assert_eq!(imports.len(), 1);
            assert_eq!((imports[0].module, imports[0].name, imports[0].ty), ("custom", "hook_alias", 11));
        }
        assert!(objects.iter().all(|o| o.symbols[0].flags == 0x11));
        assert!(strong_references(&lto, &objects, &[false, false]).is_empty());
        lto.remove(0);
        assert!(
            strong_references(&lto, &objects, &[true, true]).is_empty(),
            "a retired IR input cannot leave sticky strength"
        );
    }
}

#[test]
fn weak_ir_and_definitions_do_not_promote_weak_native_references() {
    let opts = Options::default();
    for flags in [0x500, 0x100, 0x300] {
        let mut lto = Lto::new();
        lto.add_metadata("other.bc", b"", input(flags), &opts).unwrap();
        assert!(strong_references(&lto, &[object(0)], &[true]).is_empty());
    }
    for strong_first in [false, true] {
        let mut lto = Lto::new();
        let flags = if strong_first { [0x400, 0x500] } else { [0x500, 0x400] };
        for (i, flags) in flags.into_iter().enumerate() {
            lto.add_metadata(&format!("{i}.bc"), b"", input(flags), &opts).unwrap();
        }
        assert_eq!(strong_references(&lto, &[object(0)], &[true]).len(), 1);
        lto.remove(usize::from(!strong_first));
        assert!(strong_references(&lto, &[object(0)], &[true]).is_empty());
    }
}

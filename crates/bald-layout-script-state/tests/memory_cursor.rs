use bald_layout_script_empty::EmptySections;
use bald_layout_script_state::{LayoutEnv, ObjSym, ScriptSymbols};
use bald_script_decls::MemoryRegion;
use bald_script_env::Env;
use bald_script_expr::Expr;
use bald_script_sections::Sections;
use bald_script_symbol_types::snapshots::Region;
use rustc_hash::FxHashMap;
use std::cell::Cell;

#[test]
fn live_fields_use_current_cursor_and_final_fields_use_precomputed_values() {
    let declarations = vec![
        MemoryRegion {
            name: "R".into(),
            origin: Expr::Align(None, Box::new(Expr::Num(4096))),
            length: Expr::Align(None, Box::new(Expr::Num(16))),
            attributes: None,
            command_index: 0,
        },
        MemoryRegion {
            name: "S".into(),
            origin: Expr::Sym("raw".into()),
            length: Expr::Sym("object".into()),
            attributes: None,
            command_index: 0,
        },
    ];
    let mut script = Sections::from_parsed(vec![], vec![], vec![], declarations, vec![], vec![]);
    script.lld = true;
    let symbols = FxHashMap::from_iter([(b"raw".to_vec(), 0)]);
    let previous = FxHashMap::from_iter([(b"raw".to_vec(), 0x999)]);
    let objects = FxHashMap::from_iter([
        (b"raw".to_vec(), ObjSym::Abs(0x888)),
        (b"object".to_vec(), ObjSym::Abs(0x80)),
    ]);
    let regions = [
        Region {
            name: "R".into(),
            origin: 0x50a000,
            length: 0x509130,
            cursor: 0x50a000,
        },
        Region {
            name: "S".into(),
            origin: 0,
            length: 0x80,
            cursor: 0,
        },
    ];
    for captured in [None, Some(0x509123)] {
        let empty = EmptySections {
            memory_cursor: captured,
            ..Default::default()
        };
        let env = LayoutEnv {
            relocatable: false,
            assignment: None,
            defined_at: None,
            sc: &script,
            dot: 0x401031,
            dot_section: None,
            syms: &symbols,
            sym_sections: &Default::default(),
            previous: Some(ScriptSymbols {
                values: &previous,
                sections: &Default::default(),
            }),
            asserts: None,
            body: &Default::default(),
            outsecs: &[],
            placed: &[],
            regions: &regions,
            prev: &Default::default(),
            objsyms: &objects,
            relro_end: &Cell::new(None),
            dataseg: &Cell::new(None),
            headers_used: &std::cell::Cell::new(false),
            prev_relro_len: None,
            headers_size: 0,
            page: 4096,
            empty: &empty,
        };
        assert_eq!(
            env.region_origin(b"R"),
            Some(if captured.is_some() {
                0x50a000
            } else {
                0x402000
            })
        );
        assert_eq!(
            env.region_length(b"R"),
            Some(if captured.is_some() {
                0x509130
            } else {
                0x401040
            })
        );
        assert_eq!(env.region_origin(b"S"), Some(0));
        assert_eq!(env.region_length(b"S"), Some(0x80));
        // PHDR initialization uses the separate early region tuple API.
        assert_eq!(env.region(b"R"), Some((0x50a000, 0x509130)));
    }
}

use bald_macho_dylib::MachoDylib;
use bald_macho_finish::imported_weak_definitions;
use bald_macho_ids::DylibOrdinal;
use bald_macho_names::NameTable;
use rustc_hash::FxHashMap;

#[test]
fn only_the_chosen_dylib_or_loader_can_weaken_an_import() {
    let mut names = NameTable::default();
    let name = names.try_intern(b"_s").unwrap();
    let dylibs = [MachoDylib::default(), MachoDylib { weak_exports: vec![b"_s".to_vec()], ..Default::default() }];
    for (ordinal, loader_weak, expected) in [(1, false, false), (2, false, true), (-1, false, false), (-1, true, true)]
    {
        let ordinals = FxHashMap::from_iter([(name, DylibOrdinal::from_raw(ordinal))]);
        let weak = if loader_weak { vec![b"_s".to_vec()] } else { vec![] };
        assert_eq!(imported_weak_definitions(&dylibs, &names, &ordinals, &weak).contains(&name), expected);
    }
}

use bald_coff_archive::{Archive, Member, parse_short_import};
use bald_pe_definition_types::DefImport;
use bald_pe_dll_import::{deferred, definition_imports};
use std::path::PathBuf;

fn entry(symbol: &str, module: &str, name: &str) -> DefImport {
    DefImport { internal: Some(symbol.into()), module: module.into(), name: Some(name.into()), ..Default::default() }
}

#[test]
fn definitions_use_short_imports_and_the_last_binding_of_each_symbol() {
    let definitions = [entry("t", "d.dll", "old"), entry("keep", "d.dll", "keep"), entry("t", "e.dll", "new")];
    for (machine, prefix) in [(0x8664, ""), (0x14c, "_")] {
        let archives = definition_imports(machine, &definitions).unwrap();
        let imports: Vec<_> = archives
            .iter()
            .flat_map(|(_, bytes)| {
                Archive::parse(bytes).unwrap().members.into_iter().filter_map(|(_, member)| match member {
                    Member::Import(bytes) => Some(parse_short_import(bytes).unwrap()),
                    Member::Coff(_) | Member::Thin(_) | Member::Meta => None,
                })
            })
            .collect();
        assert_eq!(imports.len(), 2);
        let t = imports.iter().find(|import| import.name == format!("{prefix}t")).unwrap();
        assert_eq!(t.dll, "e.dll");
        assert_eq!(t.import_name, "new");
        assert!(imports.iter().any(|import| import.name == format!("{prefix}keep")));
    }
}

#[test]
fn definition_and_direct_dll_events_keep_their_original_relative_order() {
    let inputs: Vec<PathBuf> = ["b.def", "d.dll", "a.def"].map(PathBuf::from).into();
    let definitions =
        [(inputs[2].clone(), vec![entry("t", "a.dll", "t")]), (inputs[0].clone(), vec![entry("t", "b.dll", "t")])];
    let direct = definition_imports(0x8664, &[entry("other", "d.dll", "other")]).unwrap().remove(0).1;
    let mut providers = vec![("d.dll".into(), inputs[1].clone(), direct.as_slice())];
    deferred::definitions(&mut providers, &definitions, &inputs, 0x8664, |bytes| Box::leak(bytes.into_boxed_slice()))
        .unwrap();
    assert_eq!(providers.iter().map(|(name, _, _)| name.as_slice()).collect::<Vec<_>>(), [b"d.dll", b"a.dll"]);
    providers.reverse();
    assert_eq!(providers[0].0, "a.dll");
}

#[test]
fn identical_bindings_do_not_move_after_a_later_distinct_provider() {
    let definitions = [entry("t", "d.dll", "t"), entry("t", "e.dll", "t"), entry("t", "d.dll", "t")];
    let generated = definition_imports(0x8664, &definitions).unwrap();
    assert_eq!(generated.len(), 1);
    assert_eq!(generated[0].0, "e.dll");
    let inputs: Vec<PathBuf> = ["a.def", "b.def", "d.dll"].map(PathBuf::from).into();
    let definitions =
        [(inputs[0].clone(), vec![entry("t", "d.dll", "t")]), (inputs[1].clone(), vec![entry("t", "e.dll", "t")])];
    let direct = definition_imports(0x8664, &[entry("t", "d.dll", "t")]).unwrap().remove(0).1;
    let mut providers = vec![("d.dll".into(), inputs[2].clone(), direct.as_slice())];
    deferred::definitions(&mut providers, &definitions, &inputs, 0x8664, |bytes| Box::leak(bytes.into_boxed_slice()))
        .unwrap();
    let imports = providers
        .iter()
        .flat_map(|(_, _, bytes)| {
            Archive::parse(bytes).unwrap().members.into_iter().filter_map(|(_, member)| match member {
                Member::Import(bytes) => Some(parse_short_import(bytes).unwrap()),
                Member::Coff(_) | Member::Thin(_) | Member::Meta => None,
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].dll, "e.dll");
}

#[test]
fn a_name_keeps_its_first_target_within_each_dll() {
    let definitions = [entry("t", "d.dll", "first"), entry("t", "e.dll", "other"), entry("t", "d.dll", "last")];
    let generated = definition_imports(0x8664, &definitions).unwrap();
    assert_eq!(generated.len(), 1);
    assert_eq!(generated[0].0, "e.dll");
    let mut first = entry("t", "d.dll", "unused");
    first.name = None;
    first.ordinal = Some(1);
    let mut second = first.clone();
    second.ordinal = Some(2);
    let generated = definition_imports(0x8664, &[first, second]).unwrap();
    let archive = Archive::parse(&generated[0].1).unwrap();
    let imports = archive
        .members
        .into_iter()
        .filter_map(|(_, member)| match member {
            Member::Import(data) => Some(parse_short_import(data).unwrap()),
            Member::Coff(_) | Member::Thin(_) | Member::Meta => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].ordinal_or_hint, 1);
}

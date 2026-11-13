use bald_coff_archive::ShortImport;
use bald_pe_names::names::NameMap;
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_symbols::imports;
use rustc_hash::FxHashMap;

fn plan(gnu: bool, direct: bool, slot: bool, count: usize) -> anyhow::Result<usize> {
    let mut defined = NameMap::from_groups(&[], |_, _| {});
    defined.insert(if slot { b"__imp_t" } else { b"t" }, ());
    let available: Vec<_> = (0..count)
        .map(|index| ShortImport {
            machine: 0x8664,
            dll: "d.dll".into(),
            name: if index == 0 { "t" } else { "unused" }.into(),
            import_name: if index == 0 { "t" } else { "unused" }.into(),
            import_type: 0,
            name_type: 1,
            direct_dll: direct,
            ordinal_or_hint: 0,
            library: "provider".into(),
            member: (index, 0),
        })
        .collect();
    let mut sections = SectionPlan {
        script_outputs: vec![],
        contribution_order: vec![],
        comdats: vec![],
        outsecs: vec![],
        out_index: FxHashMap::default(),
        placements: vec![],
        traditional_import: None,
        warnings: vec![],
        deferred_merges: vec![],
    };
    imports::plan(
        &[],
        (&available, &[], 0x8664, false, false, Some(true), false, gnu),
        &mut sections,
        &defined,
        &FxHashMap::default(),
        &FxHashMap::default(),
        &[b"__imp_t"],
    )
    .map(|plan| plan.thunk_syms.len())
}

#[test]
fn gnu_direct_provider_preserves_native_public_definition_and_import_slot() {
    for count in [1, 2] {
        assert_eq!(plan(true, true, false, count).unwrap(), 0);
        for (gnu, direct, slot) in [(false, true, false), (true, false, false), (true, true, true)] {
            let error = plan(gnu, direct, slot, count).err().unwrap();
            assert!(error.to_string().contains("duplicate symbol"), "{error}");
        }
    }
}

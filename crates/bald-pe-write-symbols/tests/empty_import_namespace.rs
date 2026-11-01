use bald_coff::CoffObject;
use bald_pe_names::names::NameMap;
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_plan::Placement;
use bald_pe_write_symbols::imports;
use bald_pe_write_types::OutputSectionId;
use rustc_hash::FxHashMap;

fn object(security: bool, bad_relocation: bool) -> Vec<u8> {
    let sections = 1 + usize::from(security);
    let raw = 20 + sections * 40;
    let relocation = raw + 8 + usize::from(security) * 4;
    let symbols = relocation + usize::from(bad_relocation) * 10;
    let mut b = vec![0; symbols + 3 * 18 + 4];
    b[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    b[2..4].copy_from_slice(&(sections as u16).to_le_bytes());
    b[8..12].copy_from_slice(&(symbols as u32).to_le_bytes());
    b[12..16].copy_from_slice(&3u32.to_le_bytes());
    b[20..25].copy_from_slice(b".text");
    b[36..40].copy_from_slice(&8u32.to_le_bytes());
    b[40..44].copy_from_slice(&(raw as u32).to_le_bytes());
    b[56..60].copy_from_slice(&0x60000020u32.to_le_bytes());
    b[raw] = 0xc3;
    if bad_relocation {
        b[44..48].copy_from_slice(&(relocation as u32).to_le_bytes());
        b[52..54].copy_from_slice(&1u16.to_le_bytes());
        b[relocation + 4..relocation + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        b[relocation + 8..relocation + 10].copy_from_slice(&1u16.to_le_bytes());
    }
    if security {
        b[60..67].copy_from_slice(b".sxdata");
        b[76..80].copy_from_slice(&4u32.to_le_bytes());
        b[80..84].copy_from_slice(&((raw + 8) as u32).to_le_bytes());
        b[96..100].copy_from_slice(&0x40000040u32.to_le_bytes());
        b[raw + 8..raw + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    b[symbols..symbols + 5].copy_from_slice(b"entry");
    b[symbols + 12..symbols + 14].copy_from_slice(&1i16.to_le_bytes());
    b[symbols + 16] = 2;
    b[symbols + 17] = 1; // A real auxiliary entry remains a placeholder in the parsed table.
    b[symbols + 36..symbols + 43].copy_from_slice(b"missing");
    b[symbols + 52] = 2;
    b[symbols + 54..].copy_from_slice(&4u32.to_le_bytes());
    b
}

fn plan(bytes: &[u8], gc: bool, safe_seh: bool) -> anyhow::Result<(u64, usize, usize, usize)> {
    let objects = [CoffObject::parse("native.obj", bytes)?];
    let defined = NameMap::from_groups(&[], |_, _| {});
    let mut sections = SectionPlan {
        script_outputs: Vec::new(),
        contribution_order: Vec::new(),
        comdats: vec![],
        outsecs: vec![],
        out_index: FxHashMap::default(),
        placements: vec![
            objects[0]
                .sections
                .iter()
                .map(|_| Placement {
                    out: OutputSectionId::from_usize_unchecked(0),
                    off: 0,
                    dropped: false,
                    collected: false,
                    folded: false,
                    local_only: false,
                script_sequence: 0,
                })
                .collect(),
        ],
        traditional_import: None,
        warnings: vec![],
        deferred_merges: vec![],
    };
    imports::plan(
        &objects,
        (&[], &[], 0x8664, safe_seh, false, None, gc),
        &mut sections,
        &defined,
        &FxHashMap::default(),
        &FxHashMap::default(),
        &[],
    )
    .map(|plan| {
        (
            plan.idata.size,
            plan.thunk_syms.len(),
            plan.forced_symbols.len(),
            plan.forced_imports.len(),
        )
    })
}

#[test]
fn noref_native_object_and_aux_symbols_need_no_import_table() {
    let result = plan(&object(false, false), false, false).unwrap();
    assert_eq!(result, (0, 0, 0, 0));
}

#[test]
fn empty_import_namespace_keeps_security_and_gc_bounds_checks() {
    let security = plan(&object(true, false), false, true).err().unwrap();
    assert!(
        security
            .to_string()
            .contains("security metadata symbol index out of bounds")
    );
    let relocation = plan(&object(false, true), true, false).err().unwrap();
    assert!(relocation.to_string().contains("relocation names symbol"));
}

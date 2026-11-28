use bald_binary_read::endian::{ByteOrder, Le};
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
    Le::put_at::<u16>(&mut b, 0, 0x8664u16);
    Le::put_at(&mut b, 2, sections as u16);
    Le::put_at(&mut b, 8, symbols as u32);
    Le::put_at(&mut b, 12, 3u32);
    b[20..25].copy_from_slice(b".text");
    Le::put_at(&mut b, 36, 8u32);
    Le::put_at(&mut b, 40, raw as u32);
    Le::put_at::<u32>(&mut b, 56, 0x60000020u32);
    b[raw] = 0xc3;
    if bad_relocation {
        Le::put_at(&mut b, 44, relocation as u32);
        Le::put_at(&mut b, 52, 1u16);
        Le::put_at::<u32>(&mut b, relocation + 4, u32::MAX);
        Le::put_at(&mut b, relocation + 8, 1u16);
    }
    if security {
        b[60..67].copy_from_slice(b".sxdata");
        Le::put_at(&mut b, 76, 4u32);
        Le::put_at(&mut b, 80, (raw + 8) as u32);
        Le::put_at::<u32>(&mut b, 96, 0x40000040u32);
        Le::put_at::<u32>(&mut b, raw + 8, u32::MAX);
    }
    b[symbols..symbols + 5].copy_from_slice(b"entry");
    Le::put_at(&mut b, symbols + 12, 1i16);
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
        (&[], &[], 0x8664, safe_seh, false, None, gc, false),
        &mut sections,
        &defined,
        &FxHashMap::default(),
        &FxHashMap::default(),
        &[],
    )
    .map(|plan| (plan.idata.size, plan.thunk_syms.len(), plan.forced_symbols.len(), plan.forced_imports.len()))
}

#[test]
fn noref_native_object_and_aux_symbols_need_no_import_table() {
    let result = plan(&object(false, false), false, false).unwrap();
    assert_eq!(result, (0, 0, 0, 0));
}

#[test]
fn empty_import_namespace_ignores_invalid_security_but_checks_gc_relocations() {
    // Malformed security indices do not select imports. The security planner
    // reports their warnings separately, as lld-link does.
    assert_eq!(plan(&object(true, false), false, true).unwrap(), (0, 0, 0, 0));
    let relocation = plan(&object(false, true), true, false).err().unwrap();
    assert!(relocation.to_string().contains("relocation names symbol"));
}

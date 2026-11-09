use bald_coff::CoffObject;
use bald_pe_coff_symtab::{Inputs, append};
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::{Def, OutSec, Placement};
use bald_pe_write_types::OutputSectionId;
use rustc_hash::{FxHashMap, FxHashSet};
#[test]
fn resolved_import_is_written_at_its_first_input_name_once() {
    let mut raw = vec![0u8; 100];
    raw[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    raw[2..4].copy_from_slice(&1u16.to_le_bytes());
    raw[8..12].copy_from_slice(&60u32.to_le_bytes());
    raw[12..16].copy_from_slice(&2u32.to_le_bytes());
    raw[20..25].copy_from_slice(b".text");
    raw[56..60].copy_from_slice(&0x60300020u32.to_le_bytes());
    raw[60..64].copy_from_slice(b"main");
    raw[72..74].copy_from_slice(&1i16.to_le_bytes());
    raw[74..76].copy_from_slice(&0x20u16.to_le_bytes());
    raw[76] = 2;
    raw[78..81].copy_from_slice(b"foo");
    raw[94] = 2;
    raw[96..100].copy_from_slice(&4u32.to_le_bytes());
    let objects = [CoffObject::parse("main.obj", &raw).unwrap()];
    let text = OutputSectionId::from_usize_unchecked(0);
    let data = OutputSectionId::from_usize_unchecked(1);
    let defs = NameMap::from_groups(&[vec![(b"main".as_slice(), Def::from_input(0x1000, text, 0, 0))]], |_, _| {});
    let sections = [(b".text".to_vec(), 0x60000020, 0x1000, 32), (b".idata".to_vec(), 0xc0000040, 0x2000, 16)].map(
        |(name, chars, rva, size)| OutSec {
            name,
            chars,
            rva,
            size,
            align: 16,
            file_off: 0,
            has_raw: true,
            initialized_size: None,
        },
    );
    let mut thunks = FxHashMap::default();
    thunks.insert(bstr::BString::from("foo"), 0x1010);
    let mut slots = FxHashMap::default();
    slots.insert(bstr::BString::from("foo"), 0x2000);
    let inputs = Inputs {
        objects: &objects,
        placements: &[vec![Placement { out: text, ..Default::default() }]],
        outsecs: &sections,
        order: &[text, data],
        section_numbers: &[1, 2],
        local_rvas: &[vec![0x1000, u64::MAX]],
        definitions: &defs,
        alias_publics: &[],
        absolutes: &FxHashMap::default(),
        unresolved: &FxHashSet::default(),
        import_slots: &slots,
        import_thunks: &thunks,
        range_thunks: &FxHashMap::default(),
        symbols: true,
        tail_merge_strings: false,
        referenced_only: true,
        discardable_long_names: false,
        warn_long_names: false,
        short_names: Some(false),
        discard_locals: false,
        retain: None,
    };
    let mut f = vec![0; 0x204];
    f[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    append(&mut f, &inputs, &mut Vec::new());
    let at = u32::from_le_bytes(f[0x8c..0x90].try_into().unwrap()) as usize;
    let n = u32::from_le_bytes(f[0x90..0x94].try_into().unwrap()) as usize;
    let strings = at + n * 18;
    let names: Vec<_> = f[at..strings]
        .chunks(18)
        .map(|r| {
            if r[..4] == [0; 4] {
                let start = strings + u32::from_le_bytes(r[4..8].try_into().unwrap()) as usize;
                let tail = &f[start..];
                tail[..tail.iter().position(|&b| b == 0).unwrap()].to_vec()
            } else {
                r[..8].split(|&b| b == 0).next().unwrap().to_vec()
            }
        })
        .collect();
    // LLD emits the thunk at its first input reference and its IAT once.
    assert_eq!(names, [b"main".as_slice(), b"foo", b"__imp_foo"]);
}

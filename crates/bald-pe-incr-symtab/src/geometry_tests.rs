use super::geometry_fixed;
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_STATIC;
use bald_pe_incr_model::{ObjectDetail, SectionState};
use bald_pe_incr_place::place::Layout;
use std::{hint::black_box, time::Instant};

fn data(sections: usize, repeats: usize, interleaved: bool) -> Vec<u8> {
    let count = sections * repeats;
    let at = 20 + 40 * sections;
    let mut bytes = vec![0; at + count * 18 + 4];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&(sections as u16).to_le_bytes());
    bytes[8..12].copy_from_slice(&(at as u32).to_le_bytes());
    bytes[12..16].copy_from_slice(&(count as u32).to_le_bytes());
    bytes[at + count * 18..].copy_from_slice(&4u32.to_le_bytes());
    for i in 0..sections {
        bytes[20 + i * 40..25 + i * 40].copy_from_slice(b".text");
    }
    for i in 0..count {
        let record = &mut bytes[at + i * 18..at + (i + 1) * 18];
        record[..8].copy_from_slice(b"function");
        let section = if interleaved { i % sections } else { i / repeats };
        record[12..14].copy_from_slice(&((section + 1) as i16).to_le_bytes());
        record[16] = 2;
    }
    bytes
}
fn detail(object: &CoffObject<'_>) -> ObjectDetail {
    let keys = bald_pe_incr_model::keys::section_keys(object, &vec![None; object.sections.len()]);
    ObjectDetail {
        sections: keys
            .into_iter()
            .enumerate()
            .map(|(i, key)| SectionState { key, out: 0, off: i as u64 * 16, len: 0, capacity: 16 })
            .collect(),
        pinned: vec![],
        pdb_state: vec![],
    }
}
fn layout(detail: ObjectDetail) -> Layout {
    Layout {
        features: 0,
        placed: vec![],
        shared: vec![],
        pdata: vec![],
        outs: vec![],
        actual: vec![],
        public: vec![],
        thunks: vec![],
        freed: vec![],
        old_ranges: vec![],
        detail,
        new_names: vec![],
        gone_names: vec![],
    }
}

#[test]
fn repeated_section_proofs_keep_rejections_and_missing_slots() {
    for interleaved in [false, true] {
        let bytes = data(4, 16, interleaved);
        let mut object = CoffObject::parse("fixture.obj", &bytes).unwrap();
        let mut old = detail(&object);
        let mut new = layout(detail(&object));
        assert!(geometry_fixed(Some(&old), &object, &new));
        assert!(!geometry_fixed(None, &object, &new));
        new.detail.sections[3].off += 1;
        assert!(!geometry_fixed(Some(&old), &object, &new));
        new.detail.sections[3].off -= 1;
        new.pdata.push(3);
        assert!(!geometry_fixed(Some(&old), &object, &new));
        new.pdata.clear();
        new.detail.sections.pop();
        assert!(!geometry_fixed(Some(&old), &object, &new));
        old.sections.pop();
        assert!(geometry_fixed(Some(&old), &object, &new));
        // An out-of-range selected section remains a failed proof.
        object.symbols.last_mut().unwrap().section_number = 5;
        assert!(!geometry_fixed(Some(&old), &object, &new));
        for prefix in [b'.', b'$'] {
            object.symbols.last_mut().unwrap().name_raw[0] = prefix;
            assert!(!geometry_fixed(Some(&old), &object, &new));
        }
    }
}

#[test]
fn only_auxiliary_section_definitions_skip_geometry_proofs() {
    let mut bytes = data(1, 2, false);
    let at = 60;
    bytes[at..at + 8].copy_from_slice(b".text\0\0\0");
    bytes[at + 16] = IMAGE_SYM_CLASS_STATIC;
    bytes[at + 17] = 1;
    bytes[at + 18..at + 36].fill(0);
    let mut object = CoffObject::parse("fixture.obj", &bytes).unwrap();
    let old = detail(&object);
    let mut new = layout(detail(&object));
    new.detail.sections[0].off += 1;
    assert!(object.first_aux_record(0).is_some());
    assert!(geometry_fixed(Some(&old), &object, &new));
    object.symbols[0].aux_count = 0;
    assert!(!geometry_fixed(Some(&old), &object, &new));
    object.symbols[0].aux_count = 1;
    object.symbols[0].sym_type = 0x20;
    assert!(!geometry_fixed(Some(&old), &object, &new));
}

#[test]
#[ignore = "component benchmark"]
fn geometry_bench() {
    for sections in [1, 16, 1024] {
        for repeats in [1, 16] {
            for interleaved in [false, true] {
                let bytes = data(sections, repeats, interleaved);
                let object = CoffObject::parse("fixture.obj", &bytes).unwrap();
                let old = detail(&object);
                let new = layout(detail(&object));
                let iterations = if sections < 1024 { 1000 } else { 3 };
                assert!(geometry_fixed(Some(&old), &object, &new));
                let start = Instant::now();
                for _ in 0..iterations {
                    black_box(geometry_fixed(Some(black_box(&old)), black_box(&object), black_box(&new)));
                }
                println!(
                    "BENCH {{\"case\":\"{sections}-{repeats}-{interleaved}\",\"iterations\":{iterations},\"result\":true,\"ns\":{}}}",
                    start.elapsed().as_nanos()
                );
            }
        }
    }
}
